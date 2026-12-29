"""Connexion au serveur, informations et sessions éphémères."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from anonymous import __version__
from anonymous.common import wire
from anonymous.server import access, auth, state
from anonymous.server import session as session_module
from anonymous.server.config import Config
from anonymous.server.protocol import LoginRequest, SessionRequest, b64d

router = APIRouter()


@router.post("/auth/login")
def login(data: LoginRequest, request: Request):
    if not Config["auth"]["enabled"]:
        raise HTTPException(status_code=400, detail="l'authentification n'est pas activée sur ce serveur.")

    ip = access._client_ip(request)
    access._check_rate_limit(state.message_limiter, state.message_cooldown, f"login:{ip}", "trop de tentatives, réessayez plus tard.")

    if not auth.verify_password(data.password, Config["auth"]["password_hash"]):
        raise HTTPException(status_code=401, detail="mot de passe incorrect.")

    token = auth.issue_token()
    return {"token": token, "expires_in": auth.TOKEN_TTL_SECONDS}


# ============================================================
# INFOS SERVEUR / SANTÉ
# ============================================================

@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/server-info")
def server_info():
    return {
        "protocol_version": wire.PROTOCOL_VERSION,
        "server_version": __version__,
        "auth_required": Config["auth"]["enabled"],
        "max_message_size": Config["messages"]["max_size"],
        "max_file_size": Config["files"]["max_file_size"],
        "files_enabled": Config["files"]["enabled"],
        "key_rotation_messages": Config["crypto"]["key_rotation_messages"],
        "key_rotation_seconds": Config["crypto"]["key_rotation_seconds"],
        "session_ttl_seconds": Config["session"]["ttl_seconds"],
        "features": dict(Config["features"]),
        "e2ee": Config["privacy"]["e2ee"],
        "ratelimit": {
            "messages_per_minute": Config["ratelimit"]["messages_per_minute"],
            "uploads_per_minute": Config["ratelimit"]["uploads_per_minute"],
            # Toujours annoncé, comme demandé : les clients (et les
            # humains) doivent savoir si un cooldown progressif est
            # actif sur ce serveur avant de s'y heurter.
            "progressive_cooldown_enabled": Config["ratelimit"]["progressive_cooldown_enabled"],
        },
        # N'indique QUE le mécanisme (mot de passe requis ou non pour
        # revendiquer le rôle admin), jamais qui est actuellement
        # admin — voir docs/crypto.md "Administration sans identité".
        "admin_password_required": bool(Config["admin"]["password_hash"]),
    }


# ============================================================
# SESSION ÉPHÉMÈRE (identité visuelle "Anonymous #XXXXXX")
# ============================================================

@router.post("/session")
def create_session(data: SessionRequest, request: Request):
    """Établit une session éphémère : le client fournit une clé
    publique Ed25519 fraîchement générée (jamais réutilisée d'une
    session à l'autre), le serveur lui attribue en retour un
    session_id aléatoire et un numéro pseudonyme "Anonymous #XXXXXX".

    Rien de ceci n'est stocké en base ni journalisé — voir session.py.
    """

    access._require_auth(request.headers.get("authorization"))

    ip = access._client_ip(request)
    access._check_rate_limit(state.session_limiter, state.session_cooldown, ip, "trop de sessions créées, ralentissez.")

    try:
        public_key_bytes = b64d(data.public_key)
    except Exception:
        raise HTTPException(status_code=422, detail="clé publique invalide (encodage).")

    try:
        session_id, number, ttl = state.session_registry.create_session(public_key_bytes)
    except session_module.SessionLimitReached as error:
        raise HTTPException(status_code=503, detail=str(error))
    except session_module.InvalidPublicKey as error:
        raise HTTPException(status_code=422, detail=str(error))

    return {"session_id": session_id, "anonymous_number": number, "expires_in": ttl}
