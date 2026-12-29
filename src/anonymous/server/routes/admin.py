"""Administration éphémère."""

from __future__ import annotations

import logging
import time

from fastapi import APIRouter, HTTPException, Request

from anonymous.server import access, auth, database, moderation, state
from anonymous.server import config as config_module
from anonymous.server.config import Config
from anonymous.server.protocol import (
    AdminClaimRequest,
    AdminReloadRequest,
    AdminRequest,
    AdminRoomPasswordRequest,
    AdminRoomTtlRequest,
    b64d,
    is_valid_room_name,
)

router = APIRouter()
logger = logging.getLogger("anonymous.server")
ADMIN_CLOCK_SKEW_SECONDS = 120


# ============================================================
# ADMINISTRATION ÉPHÉMÈRE — voir docs/crypto.md "Administration sans
# identité" et session.py. Aucun autre client ne peut jamais savoir
# qui est admin : ce statut n'apparaît dans AUCUNE réponse publique
# (enveloppes, /rooms, /status, /api/stats).
# ============================================================

def _verify_admin_action(data: AdminRequest, *, require_admin: bool = True) -> None:
    try:
        signature_bytes = b64d(data.signature)
    except ValueError:
        raise HTTPException(status_code=422, detail="signature invalide (encodage).")

    if abs(time.time() - data.timestamp) > ADMIN_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="requête expirée : vérifiez l'horloge.")

    if not state.session_registry.verify_signature(data.session_id, data.canonical_bytes(), signature_bytes):
        raise HTTPException(status_code=401, detail="signature invalide.")

    if not state.session_registry.register_nonce(data.session_id, data.nonce):
        raise HTTPException(status_code=401, detail="requête déjà utilisée.")

    if require_admin and not state.session_registry.is_admin(data.session_id):
        raise HTTPException(status_code=403, detail="privilèges administrateur requis.")


@router.post("/admin/claim")
def admin_claim(data: AdminClaimRequest, request: Request):
    """Donne le rôle admin à la session qui connaît le mot de passe.

    Sans `[admin] password_hash`, l'administration réseau est désactivée.
    """

    access._require_auth(request.headers.get("authorization"))

    ip = access._client_ip(request)
    access._check_rate_limit(
        state.session_limiter, state.session_cooldown, f"admin-claim:{ip}", "trop de tentatives, ralentissez."
    )
    _verify_admin_action(data, require_admin=False)

    password_hash = Config["admin"]["password_hash"]
    if not password_hash:
        raise HTTPException(status_code=403, detail="administration désactivée sur ce serveur.")
    if not data.password or not auth.verify_password(data.password, password_hash):
        raise HTTPException(status_code=401, detail="mot de passe administrateur incorrect.")

    state.session_registry.mark_admin(data.session_id)
    return {"is_admin": True}


@router.post("/admin/reload")
def admin_reload(data: AdminReloadRequest, request: Request):
    """Recharge à chaud la configuration et la liste de mots bannis,
    sans redémarrer le serveur (équivalent manuel de
    `systemctl reload anonymous-server` / la revérification
    périodique automatique — voir retention.py)."""

    access._require_auth(request.headers.get("authorization"))
    _verify_admin_action(data)

    try:
        changed_sections = config_module.reload_hot_fields()
    except config_module.ConfigError as error:
        raise HTTPException(status_code=400, detail=f"configuration invalide, non appliquée : {error}")

    state._apply_ratelimit_config(changed_sections)

    if Config["moderation"]["banned_words_enabled"]:
        moderation.load_words(Config["moderation"]["banned_words_file"])

    logger.info("configuration reloaded via /admin/reload")

    return {"reloaded_sections": changed_sections}


@router.post("/admin/rooms/password")
def admin_set_room_password(data: AdminRoomPasswordRequest, request: Request):
    """Change (ou retire) le mot de passe d'un salon existant SANS
    perdre son historique de messages."""

    access._require_auth(request.headers.get("authorization"))
    _verify_admin_action(data)

    if not is_valid_room_name(data.room, Config["rooms"]["max_room_name_length"]):
        raise HTTPException(status_code=422, detail="nom de salon invalide.")

    password_hash = auth.hash_password(data.password) if data.password else None
    updated = database.set_room_password(data.room, password_hash)

    if not updated:
        raise HTTPException(status_code=404, detail="salon introuvable.")

    return {"room": data.room, "has_password": bool(password_hash)}


@router.post("/admin/rooms/ttl")
def admin_set_room_ttl(data: AdminRoomTtlRequest, request: Request):
    access._require_auth(request.headers.get("authorization"))
    _verify_admin_action(data)
    if not database.set_room_ttl(data.room, data.ttl_seconds):
        raise HTTPException(status_code=404, detail="salon inconnu.")
    return {"room": data.room, "ttl_seconds": data.ttl_seconds}
