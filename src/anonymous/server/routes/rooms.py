"""Liste et création de salons."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from anonymous.server import access, auth, database, state
from anonymous.server.config import Config
from anonymous.server.protocol import RoomCreateRequest, is_valid_room_name

router = APIRouter()


# ============================================================
# SALONS — endpoints publics (liste + création explicite)
# ============================================================

@router.get("/rooms")
def list_rooms(request: Request):
    access._require_auth(request.headers.get("authorization"))

    rooms_config = Config["rooms"]

    if not rooms_config["enabled"]:
        return {"enabled": False, "rooms": []}

    return {"enabled": True, "rooms": database.list_rooms()}


@router.post("/rooms")
def create_room(data: RoomCreateRequest, request: Request):
    access._require_auth(request.headers.get("authorization"))

    rooms_config = Config["rooms"]

    if not rooms_config["enabled"]:
        raise HTTPException(status_code=403, detail="les salons sont désactivés sur ce serveur.")

    if not rooms_config["allow_public_rooms"]:
        raise HTTPException(
            status_code=403,
            detail="la création de salon par les clients est désactivée par l'administrateur.",
        )

    ip = access._client_ip(request)
    access._check_rate_limit(
        state.session_limiter, state.session_cooldown, f"room-create:{ip}", "trop de créations de salon, ralentissez."
    )

    if not is_valid_room_name(data.name, rooms_config["max_room_name_length"]):
        raise HTTPException(status_code=422, detail="nom de salon invalide.")

    if database.count_rooms() >= rooms_config["max_rooms"]:
        raise HTTPException(status_code=403, detail="nombre maximal de salons atteint.")

    password_hash = auth.hash_password(data.password) if data.password else None
    row = database.create_room(data.name, password_hash, data.ttl_seconds)

    if row is None:
        raise HTTPException(status_code=409, detail="ce salon existe déjà.")

    return {"name": row["name"], "has_password": bool(row["password_hash"])}
