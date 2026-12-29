"""Format du protocole v3, partagé par le client et le serveur.

Tous les octets signés ou authentifiés sont préfixés par leur longueur :
aucun champ ne peut « déborder » sur le suivant.
"""

from __future__ import annotations

import base64
import re

PROTOCOL_VERSION = 3
NONCE_SIZE = 12
ALGORITHMS = ("AES-256-GCM", "ChaCha20-Poly1305")
ROOM_PASSWORD_HEADER = "x-anonymous-room-password"

_ROOM_NAME_RE = re.compile(r"[a-zA-Z0-9_-]+")


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(data: str) -> bytes:
    """Décodage base64url strict ; lève `ValueError` si invalide."""
    padded = data + "=" * (-len(data) % 4)
    return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)


def is_valid_room_name(name: str, max_length: int = 64) -> bool:
    return len(name) <= max_length and _ROOM_NAME_RE.fullmatch(name) is not None


def encode_fields(*fields: str | int) -> bytes:
    encoded = (str(field).encode("utf-8") for field in fields)
    return b"".join(len(value).to_bytes(4, "big") + value for value in encoded)


def envelope_signing_bytes(
    room: str, version: int, type_: str, algorithm: str, key_id: str, nonce: str, ciphertext: str
) -> bytes:
    return encode_fields("anonymous/v3/message", room, version, type_, algorithm, key_id, nonce, ciphertext)


def admin_signing_bytes(session_id: str, nonce: str, timestamp: int, action: str, *params: str) -> bytes:
    return encode_fields("anonymous/v3/admin", session_id, nonce, timestamp, action, *params)
