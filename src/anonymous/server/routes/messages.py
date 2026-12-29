"""Envoi et lecture des enveloppes chiffrées."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request

from anonymous.server import access, database, moderation, state
from anonymous.server.config import Config
from anonymous.server.protocol import SignedEnvelopeIn, b64d, b64e
from anonymous.server.routes.realtime import broadcast

router = APIRouter()


# ============================================================
# ENVELOPPE PUBLIQUE (jamais de champ d'identité)
# ============================================================

def public_envelope(message: dict) -> dict:
    return {
        "id": message["id"],
        "protocol_version": message["protocol_version"],
        "type": message["envelope_type"],
        "algorithm": message["algorithm"],
        "key_id": message["key_id"],
        "nonce": message["nonce"],
        "ciphertext": message["ciphertext"],
        "created_at": message["created_at"],
        "anonymous_number": message["anonymous_number"],
        "room": message["room"],
        # NULL pour tout ce qui ne consomme pas de numéro dans son
        # salon (réactions, kx) — voir ROOM_SEQ_TYPES dans database.py.
        # `message.get(...)` plutôt que `message[...]` : une base créée
        # avant cette colonne ne l'a pas forcément tant que la requête
        # ne la sélectionne pas explicitement (SELECT * la couvre ici).
        "room_seq": message.get("room_seq"),
        "sender_key": message.get("sender_key"),
        "signature": message.get("signature"),
        "signed_room": message.get("signed_room"),
        "expires_at": message.get("expires_at"),
    }


# ============================================================
# MESSAGES
# ============================================================

@router.post("/messages")
async def create_new_message(envelope: SignedEnvelopeIn, request: Request):
    access._require_auth(request.headers.get("authorization"))

    ip = access._client_ip(request)
    access._check_rate_limit(state.message_limiter, state.message_cooldown, ip, "trop de messages, ralentissez.")

    try:
        envelope.validate_semantics(Config["messages"]["max_size"])
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))

    if envelope.type == "reaction" and not Config["features"]["reactions_enabled"]:
        raise HTTPException(status_code=403, detail="les réactions sont désactivées sur ce serveur.")

    session_info = state.session_registry.get(envelope.session_id)
    if session_info is None:
        raise HTTPException(
            status_code=401,
            detail="session inconnue ou expirée : établissez une nouvelle session via /session.",
        )

    try:
        signature_bytes = b64d(envelope.signature)
    except Exception:
        raise HTTPException(status_code=422, detail="signature invalide (encodage).")

    if not state.session_registry.verify_signature(
        envelope.session_id, envelope.canonical_bytes(), signature_bytes
    ):
        # Signature invalide : soit corruption, soit tentative
        # d'usurpation d'un session_id qui ne nous appartient pas.
        # Dans les deux cas, le message est refusé sans distinction
        # (ne pas donner d'indice permettant d'affiner une attaque).
        raise HTTPException(status_code=401, detail="signature invalide : message refusé.")

    # Mode non-E2EE explicite (voir `[privacy] e2ee` — désactivé par
    # défaut, voir docs/privacy.md). Le serveur ne peut inspecter le
    # contenu QUE dans ce mode, où `ciphertext` transporte en réalité
    # du texte en clair (algorithm="none"). En E2EE (mode par défaut),
    # cette branche n'est jamais atteinte : "none" est refusé plus haut.
    if envelope.algorithm == "none":
        if Config["privacy"]["e2ee"]:
            raise HTTPException(
                status_code=422,
                detail="algorithme en clair refusé : ce serveur exige le chiffrement de bout en bout.",
            )

        if Config["moderation"]["banned_words_enabled"] and moderation.contains_banned_word(
            envelope.ciphertext
        ):
            # Volontairement générique — voir le cahier des charges
            # d'origine : ne jamais révéler QUEL mot a déclenché le
            # rejet, ni à qui appartenait le message.
            raise HTTPException(status_code=422, detail="message rejected")
    elif Config["moderation"]["banned_words_enabled"] and not Config["privacy"]["e2ee"]:
        # e2ee=false mais le client a quand même chiffré : rien à
        # inspecter, on laisse passer (voir docs/privacy.md, la
        # modération réelle exige explicitement algorithm="none").
        pass

    # Signature vérifiée : on peut créer le salon et refuser les rejeux.
    room_name = await asyncio.to_thread(
        access._resolve_room, envelope.room, envelope.room_password, ip, create=True
    )
    if not state.session_registry.register_nonce(envelope.session_id, envelope.nonce):
        raise HTTPException(status_code=409, detail="message déjà reçu.")

    message = database.create_message(
        envelope_type=envelope.type,
        protocol_version=envelope.protocol_version,
        algorithm=envelope.algorithm,
        key_id=envelope.key_id,
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
        anonymous_number=session_info.anonymous_number,
        room=room_name,
        sender_key=b64e(session_info.public_key_bytes),
        signature=b64e(signature_bytes),
        signed_room=envelope.room,
    )

    public = public_envelope(message)

    await broadcast({"type": "message_created", "envelope": public}, room=room_name)

    return public


@router.get("/messages")
def history(request: Request, limit: int = 50, room: str | None = None):
    access._require_auth(request.headers.get("authorization"))
    limit = max(1, min(limit, 200))

    room_name = access._resolve_room(
        room or "", access.room_password_from(request.headers), access._client_ip(request)
    )

    return {
        "room": room_name,
        "messages": [public_envelope(m) for m in database.get_messages(limit, room=room_name)],
    }


@router.get("/messages/{message_id}")
def get_one_message(message_id: int, request: Request):
    access._require_auth(request.headers.get("authorization"))

    message = database.get_message(message_id)

    if message is None:
        raise HTTPException(status_code=404, detail="message introuvable.")

    access.check_room_password(
        database.get_room(message["room"]),
        access.room_password_from(request.headers),
        access._client_ip(request),
    )
    return public_envelope(message)
