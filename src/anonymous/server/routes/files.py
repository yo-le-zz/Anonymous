"""Dépôt et lecture des fichiers chiffrés."""

from __future__ import annotations

import secrets

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from anonymous.server import access, database, state
from anonymous.server.config import Config
from anonymous.server.protocol import UploadCreateRequest
from anonymous.server.storage import FileTooLarge, StorageQuotaExceeded

router = APIRouter()


# ============================================================
# FICHIERS
# ============================================================

async def _iter_request_body(request: Request):
    async for chunk in request.stream():
        if chunk:
            yield chunk


@router.post("/files")
async def upload_file(request: Request):
    access._require_auth(request.headers.get("authorization"))

    if not Config["files"]["enabled"]:
        raise HTTPException(status_code=403, detail="les fichiers sont désactivés sur ce serveur.")

    ip = access._client_ip(request)
    access._check_rate_limit(state.upload_limiter, state.upload_cooldown, ip, "trop d'envois de fichiers, ralentissez.")

    current_usage = database.total_storage_bytes() + database.pending_uploads()[1]

    try:
        file_id, size = await state.file_storage.save_stream(
            _iter_request_body(request), current_usage
        )
    except FileTooLarge as error:
        raise HTTPException(status_code=413, detail=str(error))
    except StorageQuotaExceeded as error:
        raise HTTPException(status_code=507, detail=str(error))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    database.register_file(file_id, size)

    return {"file_id": file_id, "size_bytes": size}


@router.get("/files/{file_id}")
def download_file(file_id: str, request: Request):
    access._require_auth(request.headers.get("authorization"))

    record = database.get_file_record(file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="fichier introuvable.")

    try:
        handle = state.file_storage.open_for_read(file_id)
    except (FileNotFoundError, ValueError):
        raise HTTPException(status_code=404, detail="fichier introuvable.")

    def iterator():
        try:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            handle.close()

    return StreamingResponse(iterator(), media_type="application/octet-stream")


# ENVOIS REPRENABLES : créer, puis PUT des morceaux à la suite.

MAX_PIECE = 4 * 1024 * 1024
MAX_PENDING_UPLOADS = 50


def _require_files(request: Request) -> None:
    access._require_auth(request.headers.get("authorization"))
    if not Config["files"]["enabled"]:
        raise HTTPException(status_code=403, detail="les fichiers sont désactivés sur ce serveur.")


def _upload_or_404(upload_id: str) -> dict:
    record = database.get_upload(upload_id)
    if record is None:
        raise HTTPException(status_code=404, detail="envoi inconnu ou expiré.")
    return record


def _status(record: dict) -> dict:
    if record["file_id"]:
        return {"offset": record["size_bytes"], "file_id": record["file_id"]}
    return {"offset": state.file_storage.partial_size(record["upload_id"]), "file_id": None}


@router.post("/uploads")
def create_upload(data: UploadCreateRequest, request: Request):
    _require_files(request)
    ip = access._client_ip(request)
    access._check_rate_limit(state.upload_limiter, state.upload_cooldown, ip, "trop d'envois de fichiers, ralentissez.")

    if data.size > state.file_storage.max_file_size:
        raise HTTPException(status_code=413, detail="fichier trop volumineux.")
    count, reserved = database.pending_uploads()
    if count >= MAX_PENDING_UPLOADS:
        raise HTTPException(status_code=429, detail="trop d'envois en cours sur ce serveur.")
    if database.total_storage_bytes() + reserved + data.size > state.file_storage.max_storage_bytes:
        raise HTTPException(status_code=507, detail="quota de stockage atteint.")

    upload_id = secrets.token_urlsafe(24)
    database.create_upload(upload_id, data.size)
    return {"upload_id": upload_id, "offset": 0}


@router.get("/uploads/{upload_id}")
def upload_status(upload_id: str, request: Request):
    _require_files(request)
    return _status(_upload_or_404(upload_id))


@router.put("/uploads/{upload_id}")
async def upload_piece(upload_id: str, offset: int, request: Request):
    _require_files(request)
    body = await request.body()

    # Aucun « await » à partir d'ici : contrôle et écriture sont indivisibles.
    record = _upload_or_404(upload_id)
    if record["file_id"]:
        return _status(record)
    current = state.file_storage.partial_size(upload_id)
    if offset != current:
        return {"offset": current, "file_id": None}
    if not body or len(body) > MAX_PIECE or current + len(body) > record["size_bytes"]:
        raise HTTPException(status_code=413, detail="morceau vide ou trop grand.")

    current = state.file_storage.append(upload_id, body)
    file_id = None
    if current == record["size_bytes"]:
        file_id = state.file_storage.finish(upload_id)
        database.register_file(file_id, current)
    database.touch_upload(upload_id, file_id)
    return {"offset": current, "file_id": file_id}
