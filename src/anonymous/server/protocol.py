"""
Modèles Pydantic de l'enveloppe opaque échangée avec les clients.

Le serveur valide UNIQUEMENT la forme du payload (tailles, champs
attendus) : il n'a ni la capacité ni le besoin de comprendre son
contenu. Aucun champ d'identité permanente (username, client_id,
owner, ip...) n'existe dans ces modèles.

`session_id` et `signature` (voir `SignedEnvelopeIn`) ne sont PAS des
identités permanentes : `session_id` désigne une session éphémère en
RAM (session.py) qui expire et disparaît au redémarrage, et
`signature` ne fait que prouver que l'expéditeur possède la clé
privée Ed25519 associée à CETTE session — exactement ce qu'il faut
pour empêcher l'usurpation, rien de plus.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from anonymous.common import wire
from anonymous.common.wire import PROTOCOL_VERSION, b64d, b64e, is_valid_room_name

__all__ = ["b64d", "b64e", "is_valid_room_name"]

ALLOWED_TYPES = {"msg", "file", "kx", "reaction"}
ALLOWED_ALGORITHMS = {*wire.ALGORITHMS, "none"}
MAX_SIGNATURE_B64 = 4600  # Ed25519 + ML-DSA-65 : 3373 octets
MAX_PUBLIC_KEY_B64 = 2700  # Ed25519 + ML-DSA-65 : 1984 octets


class EnvelopeIn(BaseModel):
    protocol_version: int = Field(ge=PROTOCOL_VERSION, le=PROTOCOL_VERSION)
    type: str = Field(max_length=16)
    algorithm: str = Field(max_length=32)
    key_id: str = Field(min_length=1, max_length=256)
    nonce: str = Field(min_length=1, max_length=64)
    ciphertext: str = Field(min_length=1)

    def validate_semantics(self, max_size: int) -> None:
        if self.type not in ALLOWED_TYPES:
            raise ValueError(f"type inconnu : {self.type}")

        if self.algorithm not in ALLOWED_ALGORITHMS:
            raise ValueError(f"algorithme inconnu : {self.algorithm}")

        if len(self.ciphertext) > max_size:
            raise ValueError("message trop volumineux.")


class SignedEnvelopeIn(EnvelopeIn):
    """Enveloppe + preuve de provenance de session (voir docs/crypto.md
    §"Session éphémère et signature"). `session_id` et `signature`
    concernent uniquement la vérification anti-usurpation ; ils ne
    sont jamais stockés en base (seul `anonymous_number`, dérivé de la
    session au moment de l'acceptation, est stocké — voir database.py).

    `room` désigne le CANAL public côté serveur (comme un salon IRC),
    pas une identité. `room_password` (en clair, uniquement transmis le
    temps de la requête HTTPS) n'est jamais stocké ni journalisé — seul
    son hash Argon2id l'est, dans la table `rooms`, au moment de la
    création du salon. Ni `room` ni `room_password` ne font partie des
    octets signés (voir `canonical_envelope_bytes`) : ce sont des
    paramètres de routage/autorisation, pas une preuve d'identité de
    l'expéditeur."""

    session_id: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=MAX_SIGNATURE_B64)
    room: str = Field(default="general", min_length=1, max_length=64)
    room_password: str | None = Field(default=None, max_length=1024)

    def canonical_bytes(self) -> bytes:
        return wire.envelope_signing_bytes(
            self.room,
            self.protocol_version,
            self.type,
            self.algorithm,
            self.key_id,
            self.nonce,
            self.ciphertext,
        )


class SessionRequest(BaseModel):
    public_key: str = Field(min_length=1, max_length=MAX_PUBLIC_KEY_B64)


class RoomCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    ttl_seconds: int | None = Field(default=None, ge=60, le=31_536_000)
    password: str | None = Field(default=None, max_length=1024)


class LoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


# Administration : chaque signature est liée à la session, à un nonce et à l'heure.


class AdminRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=128)
    nonce: str = Field(min_length=16, max_length=64)
    timestamp: int
    signature: str = Field(min_length=1, max_length=MAX_SIGNATURE_B64)

    def signing_bytes(self, action: str, *params: str) -> bytes:
        return wire.admin_signing_bytes(self.session_id, self.nonce, self.timestamp, action, *params)

    def canonical_bytes(self) -> bytes:
        raise NotImplementedError


class AdminClaimRequest(AdminRequest):
    password: str | None = Field(default=None, max_length=1024)

    def canonical_bytes(self) -> bytes:
        return self.signing_bytes("claim")


class AdminReloadRequest(AdminRequest):
    def canonical_bytes(self) -> bytes:
        return self.signing_bytes("reload")


class AdminRoomPasswordRequest(AdminRequest):
    room: str = Field(min_length=1, max_length=64)
    password: str | None = Field(default=None, max_length=1024)

    def canonical_bytes(self) -> bytes:
        return self.signing_bytes("room-password", self.room, self.password or "")


class AdminRoomTtlRequest(AdminRequest):
    room: str = Field(min_length=1, max_length=64)
    ttl_seconds: int | None = Field(default=None, ge=60, le=31_536_000)

    def canonical_bytes(self) -> bytes:
        return self.signing_bytes("room-ttl", self.room, str(self.ttl_seconds or 0))


class UploadCreateRequest(BaseModel):
    size: int = Field(gt=0)


class MlsPublishRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=128)
    generation: str = Field(min_length=32, max_length=32, pattern="^[0-9a-f]+$")
    epoch: int = Field(ge=0, lt=2**62)
    commit: str = Field(default="", max_length=400_000)
    group_info: str = Field(min_length=1, max_length=400_000)
