"""Dépôt et lecture des fichiers chiffrés."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from anonymous.server import access, database, state
from anonymous.server.config import Config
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

    current_usage = database.total_storage_bytes()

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
