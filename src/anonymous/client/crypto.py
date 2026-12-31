"""Protocole cryptographique v3 côté client (voir docs/crypto.md).

Les primitives et les clés vivent dans le module Rust `anonymous._core` ;
ce fichier ne contient que la logique du protocole.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import secrets
import time

from anonymous import _core
from anonymous.common import wire
from anonymous.common.wire import PROTOCOL_VERSION, b64d, b64e

ALGO_AES256GCM, ALGO_CHACHA20POLY1305 = wire.ALGORITHMS
DEFAULT_ALGORITHM = ALGO_AES256GCM
INVITE_PREFIX = "anon2"
EXCHANGE_PREFIX = "anonx2"
MAX_EPOCH = 2**32 - 1
_MAX_CACHED_EPOCHS = 64


class DecryptionError(Exception):
    """Message illisible : mauvaise clé, altération ou format inconnu."""


def _context(label: str, value: str) -> bytes:
    return hashlib.sha384(wire.encode_fields(f"anonymous/v3/{label}", value)).digest()


@dataclasses.dataclass(frozen=True)
class Room:
    """Identifiant local d'un salon et son secret de chiffrement."""

    room_id: bytes
    secret: _core.SecretKey

    def fingerprint(self) -> str:
        return self.secret.fingerprint(self.room_id)

    def to_invite(self) -> str:
        return f"{INVITE_PREFIX}:{b64e(self.room_id)}:{b64e(self.secret.export())}"

    @staticmethod
    def from_invite(invite: str) -> Room:
        parts = invite.strip().split(":")
        if len(parts) != 3 or parts[0] != INVITE_PREFIX:
            raise ValueError("Format d'invitation invalide (les invitations v1 ne sont plus acceptées).")
        return Room(b64d(parts[1]), _core.SecretKey.from_bytes(b64d(parts[2])))

    @staticmethod
    def create_new() -> Room:
        return Room(secrets.token_bytes(16), _core.SecretKey.generate())

    @staticmethod
    def simple(name: str, password: str | None) -> Room:
        """Salon dérivé du nom et du mot de passe (Argon2id).

        Sans mot de passe, quiconque connaît le nom du salon (dont le
        serveur) peut le déchiffrer.
        """
        room_id = _context("simple-id", name)[:16]
        material = wire.encode_fields(name, password or "")
        return Room(room_id, _core.derive_password_key(material, _context("simple-key", name)[:16]))


def room_access_token(name: str, password: str) -> str:
    """Jeton d'accès envoyé au serveur à la place du mot de passe du salon.

    Dérivé avec un autre sel que la clé de chiffrement : le serveur
    n'apprend ni le mot de passe, ni la clé.
    """
    key = _core.derive_password_key(password.encode("utf-8"), _context("access", name)[:16])
    return b64e(key.export())


@dataclasses.dataclass
class RotationPolicy:
    max_messages: int = 100
    max_seconds: int = 3600


class EpochKeyring:
    """Clés par epoch, dérivées du secret de salon, avec cache borné."""

    def __init__(self, room: Room, policy: RotationPolicy | None = None):
        self.room = room
        self.policy = policy or RotationPolicy()
        self._cache: collections.OrderedDict[int, _core.SecretKey] = collections.OrderedDict()
        self._current_epoch = 0
        self._messages_in_epoch = 0
        self._epoch_started_at = time.monotonic()

    def key_for_epoch(self, epoch: int) -> _core.SecretKey:
        if not 0 <= epoch <= MAX_EPOCH:
            raise DecryptionError("epoch hors limites.")
        key = self._cache.get(epoch)
        if key is None:
            key = self.room.secret.derive(self.room.room_id, wire.encode_fields("anonymous/v3/epoch", epoch))
            self._cache[epoch] = key
            if len(self._cache) > _MAX_CACHED_EPOCHS:
                self._cache.popitem(last=False)
        return key

    def current_epoch(self) -> int:
        elapsed = time.monotonic() - self._epoch_started_at
        if self._messages_in_epoch >= self.policy.max_messages or elapsed >= self.policy.max_seconds:
            self._current_epoch += 1
            self._messages_in_epoch = 0
            self._epoch_started_at = time.monotonic()
        return self._current_epoch

    def note_message_sent(self) -> None:
        self._messages_in_epoch += 1

    def forget_before(self, epoch: int) -> None:
        for old in [value for value in self._cache if value < epoch]:
            del self._cache[old]


@dataclasses.dataclass
class Envelope:
    protocol_version: int
    type: str
    algorithm: str
    key_id: str
    nonce: str
    ciphertext: str
    sender_key: str = ""  # clé publique de signature de l'auteur
    signature: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)

    @staticmethod
    def from_dict(data: dict) -> Envelope:
        texts = {name: data[name] for name in ("type", "algorithm", "key_id", "nonce", "ciphertext")}
        if not all(isinstance(value, str) for value in texts.values()):
            raise ValueError("enveloppe mal formée.")
        proof = {name: str(data.get(name) or "") for name in ("sender_key", "signature")}
        return Envelope(protocol_version=int(data["protocol_version"]), **texts, **proof)


def parse_key_id(key_id: str) -> tuple[str, int]:
    room_id_b64, _, epoch = key_id.rpartition(".")
    return room_id_b64, int(epoch)


def _aad(version: int, type_: str, algorithm: str, key_id: str, sender_key: str) -> bytes:
    # La clé de l'auteur est authentifiée : le serveur ne peut pas re-signer
    # un message avec une autre clé sans casser le déchiffrement.
    return wire.encode_fields("anonymous/v3/aad", version, type_, algorithm, key_id, sender_key)


def encrypt_message(
    keyring: EpochKeyring,
    plaintext: bytes,
    algorithm: str = DEFAULT_ALGORITHM,
    envelope_type: str = "msg",
    sender_key: bytes = b"",
) -> Envelope:
    epoch = keyring.current_epoch()
    key_id = f"{b64e(keyring.room.room_id)}.{epoch}"
    nonce, ciphertext = keyring.key_for_epoch(epoch).seal(
        algorithm, plaintext, _aad(PROTOCOL_VERSION, envelope_type, algorithm, key_id, b64e(sender_key))
    )
    keyring.note_message_sent()
    return Envelope(
        PROTOCOL_VERSION, envelope_type, algorithm, key_id, b64e(nonce), b64e(ciphertext), b64e(sender_key)
    )


def decrypt_message(keyring: EpochKeyring, envelope: Envelope) -> bytes:
    if envelope.protocol_version != PROTOCOL_VERSION:
        raise DecryptionError("version de protocole non supportée.")
    try:
        room_id_b64, epoch = parse_key_id(envelope.key_id)
        if room_id_b64 != b64e(keyring.room.room_id):
            raise DecryptionError("ce message appartient à un autre salon.")
        return keyring.key_for_epoch(epoch).open(
            envelope.algorithm,
            b64d(envelope.nonce),
            b64d(envelope.ciphertext),
            _aad(
                envelope.protocol_version,
                envelope.type,
                envelope.algorithm,
                envelope.key_id,
                envelope.sender_key,
            ),
        )
    except ValueError as error:
        raise DecryptionError("échec du déchiffrement.") from error


def derive_file_key(keyring: EpochKeyring, epoch: int, file_salt: bytes) -> _core.SecretKey:
    return keyring.key_for_epoch(epoch).derive(file_salt, b"anonymous/v3/file")


# Échange de clés hybride : start -> respond -> finish


@dataclasses.dataclass
class KeyExchangeState:
    exchange_id: bytes
    keypair: _core.KemKeyPair

    def code(self) -> str:
        return _exchange_code(self.exchange_id, self.keypair.public_bytes())


def _exchange_code(exchange_id: bytes, data: bytes) -> str:
    return f"{EXCHANGE_PREFIX}:{b64e(exchange_id)}:{b64e(data)}"


def parse_exchange_code(code: str) -> tuple[bytes, bytes]:
    parts = code.strip().split(":")
    if len(parts) != 3 or parts[0] != EXCHANGE_PREFIX:
        raise ValueError("Code d'échange invalide.")
    return b64d(parts[1]), b64d(parts[2])


def start_key_exchange() -> KeyExchangeState:
    return KeyExchangeState(secrets.token_bytes(16), _core.KemKeyPair())


def respond_key_exchange(code: str) -> tuple[Room, str]:
    exchange_id, public = parse_exchange_code(code)
    ciphertext, secret = _core.hybrid_encapsulate(public, exchange_id)
    return Room(exchange_id, secret), _exchange_code(exchange_id, ciphertext)


def finish_key_exchange(state: KeyExchangeState, code: str) -> Room:
    exchange_id, ciphertext = parse_exchange_code(code)
    if exchange_id != state.exchange_id:
        raise ValueError("Ce code ne correspond pas à l'échange en cours.")
    return Room(exchange_id, state.keypair.decapsulate(ciphertext, exchange_id))


# Session éphémère : signature hybride, jamais écrite sur disque


class SigningIdentity:
    def __init__(self) -> None:
        self._keypair = _core.SigningKeyPair()

    def public_key_bytes(self) -> bytes:
        return self._keypair.public_bytes()

    def sign(self, message: bytes) -> bytes:
        return self._keypair.sign(message)


def canonical_envelope_bytes(room: str, envelope: Envelope) -> bytes:
    return wire.envelope_signing_bytes(
        room,
        envelope.protocol_version,
        envelope.type,
        envelope.algorithm,
        envelope.key_id,
        envelope.nonce,
        envelope.ciphertext,
    )


def verify_sender(room: str, envelope: Envelope) -> str | None:
    """Empreinte de la clé de l'auteur si sa signature est valide, sinon `None`."""
    try:
        public = b64d(envelope.sender_key)
        signature = b64d(envelope.signature)
    except ValueError:
        return None
    if not _core.verify_signature(public, canonical_envelope_bytes(room, envelope), signature):
        return None
    return key_fingerprint(public)


def key_fingerprint(public: bytes) -> str:
    digest = hashlib.sha384(wire.encode_fields("anonymous/v3/signer", b64e(public))).hexdigest()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def file_keyring(secret: _core.SecretKey | None = None) -> EpochKeyring:
    """Trousseau propre à un fichier. Sa clé ne dépend pas de celle du salon :
    elle voyage dans le message MLS, qui lui assure la confidentialité persistante."""
    return EpochKeyring(Room(b"anonymous-file..", secret or _core.SecretKey.generate()))
