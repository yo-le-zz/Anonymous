"""Limitation de débit, authentification et accès aux salons."""

from __future__ import annotations

from fastapi import HTTPException, Request

from anonymous.common.wire import ROOM_PASSWORD_HEADER
from anonymous.server import auth, database
from anonymous.server.config import Config
from anonymous.server.protocol import is_valid_room_name
from anonymous.server.ratelimit import ProgressiveCooldown, SlidingWindowLimiter

password_failures = SlidingWindowLimiter(max_events=10, window_seconds=60)


def _check_rate_limit(
    limiter: SlidingWindowLimiter, cooldown: ProgressiveCooldown, key: str, message: str
) -> None:
    """Applique la limite de débit, avec cooldown progressif si activé
    en configuration (voir `[ratelimit] progressive_cooldown_enabled` —
    TOUJOURS annoncé publiquement via /server-info, comme demandé)."""

    progressive = Config["ratelimit"]["progressive_cooldown_enabled"]

    if progressive:
        remaining = cooldown.remaining_seconds(key)
        if remaining > 0:
            raise HTTPException(
                status_code=429,
                detail=f"{message} (cooldown : {remaining:.0f}s restantes)",
                headers={"Retry-After": str(int(remaining) + 1)},
            )

    if not limiter.allow(key):
        if progressive:
            penalty = cooldown.register_violation(key)
            raise HTTPException(
                status_code=429,
                detail=f"{message} (cooldown : {penalty:.0f}s)",
                headers={"Retry-After": str(int(penalty) + 1)},
            )
        raise HTTPException(status_code=429, detail=message)

    if progressive:
        cooldown.register_success(key)


# ============================================================
# AUTHENTIFICATION
# ============================================================

def _client_ip(request: Request) -> str:
    # Utilisée UNIQUEMENT en mémoire pour le rate limiting (voir
    # ratelimit.py) : jamais journalisée, jamais stockée.
    if request.client is None:
        return "unknown"
    return request.client.host


def _require_auth(authorization_header: str | None) -> None:
    if not Config["auth"]["enabled"]:
        return

    token = auth.extract_bearer_token(authorization_header)

    if not auth.verify_token(token):
        raise HTTPException(status_code=401, detail="authentification requise ou jeton invalide.")


# ============================================================
# SALONS (rooms) — canaux publics, PAS une identité utilisateur
# ============================================================

def room_password_from(headers) -> str | None:
    value = headers.get(ROOM_PASSWORD_HEADER)
    return value if value and len(value) <= 128 else None


def check_room_password(row: dict | None, password: str | None, client: str) -> None:
    """Vérifie le jeton d'un salon protégé, en limitant les essais ratés."""
    if not row or not row.get("password_hash"):
        return
    if password_failures.blocked(client):
        raise HTTPException(status_code=429, detail="trop d'essais ratés, patientez.")
    if not password or not auth.verify_password(password, row["password_hash"]):
        password_failures.allow(client)
        raise HTTPException(status_code=401, detail="mot de passe de salon requis ou invalide.")


def _resolve_room(name: str, password: str | None, client: str, *, create: bool = False) -> str:
    """Autorise l'accès à un salon et retourne son nom effectif.

    Seul l'envoi d'un message (`create=True`) peut créer un salon.
    """
    rooms_config = Config["rooms"]
    if not rooms_config["enabled"]:
        return rooms_config["default_room"]

    name = name or rooms_config["default_room"]
    if not is_valid_room_name(name, rooms_config["max_room_name_length"]):
        raise HTTPException(status_code=422, detail="nom de salon invalide.")

    row = database.get_room(name)
    if row is None:
        if not rooms_config["allow_public_rooms"]:
            raise HTTPException(
                status_code=404,
                detail="salon inconnu et création libre désactivée par l'administrateur.",
            )
        if create:
            if database.count_rooms() >= rooms_config["max_rooms"]:
                raise HTTPException(status_code=403, detail="nombre maximal de salons atteint.")
            row = database.create_room(name, password_hash=None) or database.get_room(name)

    check_room_password(row, password, client)
    return name
