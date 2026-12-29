"""Tests du client (test_crypto)."""

from __future__ import annotations

import io
import os
import tempfile


os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="anonymous-test-")

import pytest
from anonymous import _core
from anonymous.client import crypto
from anonymous.common import wire
from anonymous.client import framing
from anonymous.client import media
from anonymous.client import protocol


def make_room() -> crypto.Room:
    return crypto.Room.create_new()


def test_invite_roundtrip():
    room = make_room()
    imported = crypto.Room.from_invite(room.to_invite())
    assert imported.room_id == room.room_id
    assert imported.secret == room.secret


def test_encrypt_decrypt_roundtrip():
    room = make_room()
    keyring = crypto.EpochKeyring(room)

    envelope = crypto.encrypt_message(keyring, protocol.TextPayload(body="salut le monde").encode())
    plaintext = crypto.decrypt_message(crypto.EpochKeyring(room), envelope)

    assert protocol.TextPayload.decode(plaintext).body == "salut le monde"


def test_decrypt_wrong_room_fails():
    room_a = make_room()
    room_b = make_room()

    keyring_a = crypto.EpochKeyring(room_a)
    envelope = crypto.encrypt_message(keyring_a, b"secret")

    keyring_b = crypto.EpochKeyring(room_b)
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_message(keyring_b, envelope)


def test_decrypt_wrong_nonce_fails():
    room = make_room()
    keyring = crypto.EpochKeyring(room)
    envelope = crypto.encrypt_message(keyring, b"secret")

    tampered = crypto.Envelope(**{**envelope.to_dict(), "nonce": envelope.nonce[:-2] + "AA"})
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_message(keyring, tampered)


def test_decrypt_wrong_ciphertext_fails():
    room = make_room()
    keyring = crypto.EpochKeyring(room)
    envelope = crypto.encrypt_message(keyring, b"secret")

    tampered_ct = envelope.ciphertext[:-2] + ("AA" if envelope.ciphertext[-2:] != "AA" else "BB")
    tampered = crypto.Envelope(**{**envelope.to_dict(), "ciphertext": tampered_ct})
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_message(keyring, tampered)


def test_key_rotation_advances_epoch():
    room = make_room()
    keyring = crypto.EpochKeyring(room, crypto.RotationPolicy(max_messages=2, max_seconds=99999))

    epoch_before = keyring.current_epoch()
    keyring.note_message_sent()
    keyring.note_message_sent()
    epoch_after = keyring.current_epoch()

    assert epoch_after == epoch_before + 1


def test_old_epoch_key_still_derivable_but_distinct():
    room = make_room()
    keyring = crypto.EpochKeyring(room, crypto.RotationPolicy(max_messages=1, max_seconds=99999))

    key_epoch_0 = keyring.key_for_epoch(0)
    keyring.note_message_sent()
    key_epoch_1 = keyring.key_for_epoch(keyring.current_epoch())

    assert key_epoch_0 != key_epoch_1


def test_hybrid_exchange_produces_matching_room():
    state = crypto.start_key_exchange()
    responder, reply = crypto.respond_key_exchange(state.code())
    initiator = crypto.finish_key_exchange(state, reply)
    assert initiator.secret == responder.secret
    assert initiator.fingerprint() == responder.fingerprint()


def test_hybrid_exchange_different_peers_diverge():
    state = crypto.start_key_exchange()
    first, _ = crypto.respond_key_exchange(state.code())
    second, _ = crypto.respond_key_exchange(state.code())
    assert first.secret != second.secret


def test_hybrid_exchange_tampered_reply_never_matches():
    state = crypto.start_key_exchange()
    responder, reply = crypto.respond_key_exchange(state.code())
    prefix, exchange_id, data = reply.split(":")
    raw = bytearray(crypto.b64d(data))
    raw[-1] ^= 1  # partie ML-KEM
    altered = crypto.finish_key_exchange(state, f"{prefix}:{exchange_id}:{crypto.b64e(bytes(raw))}")
    assert altered.secret != responder.secret


def test_file_chunk_encrypt_decrypt_roundtrip():
    room = make_room()
    keyring = crypto.EpochKeyring(room)
    epoch = keyring.current_epoch()

    data = os.urandom(1024 * 1024 * 2 + 777)
    file_nonce, _, chunks = media.encrypt_file_chunks(io.BytesIO(data), keyring, epoch)
    encrypted = list(chunks)

    decrypted = b"".join(
        media.decrypt_file_chunks(iter(encrypted), keyring, epoch, file_nonce, len(encrypted))
    )
    assert decrypted == data


def test_file_chunk_tampering_detected():
    room = make_room()
    keyring = crypto.EpochKeyring(room)
    epoch = keyring.current_epoch()

    data = os.urandom(1024 * 1024 + 5)
    file_nonce, _, chunks = media.encrypt_file_chunks(io.BytesIO(data), keyring, epoch)
    encrypted = list(chunks)
    encrypted[0] = bytes([encrypted[0][0] ^ 0xFF]) + encrypted[0][1:]

    with pytest.raises(crypto.DecryptionError):
        b"".join(
            media.decrypt_file_chunks(iter(encrypted), keyring, epoch, file_nonce, len(encrypted))
        )


def test_file_chunk_truncation_detected():
    room = make_room()
    keyring = crypto.EpochKeyring(room)
    epoch = keyring.current_epoch()

    data = os.urandom(1024 * 1024 * 3)
    file_nonce, _, chunks = media.encrypt_file_chunks(io.BytesIO(data), keyring, epoch)
    encrypted = list(chunks)

    with pytest.raises(crypto.DecryptionError):
        b"".join(
            media.decrypt_file_chunks(
                iter(encrypted[:-1]), keyring, epoch, file_nonce, len(encrypted)
            )
        )


def test_framing_roundtrip_with_arbitrary_network_slicing():
    chunks = [os.urandom(100), os.urandom(0) or b"x", os.urandom(50000)]
    framed = b"".join(framing.frame_chunks(iter(chunks)))

    def slice_weird(data, size):
        for i in range(0, len(data), size):
            yield data[i : i + size]

    result = list(framing.unframe_stream(slice_weird(framed, 13)))
    assert result == chunks


def test_normalize_server_url_and_ws_conversion():
    assert protocol.normalize_server_url("example.org:8000") == "http://example.org:8000"
    assert protocol.normalize_server_url("https://example.org/") == "https://example.org"

    assert protocol.build_ws_url("http://host:8000") == "ws://host:8000/ws"
    assert protocol.build_ws_url("https://host") == "wss://host/ws"

    assert protocol.is_insecure("http://host") is True
    assert protocol.is_insecure("https://host") is False


def test_build_ws_url_never_carries_a_password():
    url = protocol.build_ws_url("http://host:8000", room="general")
    assert url == "ws://host:8000/ws?room=general"


def test_text_payload_reply_to_roundtrip():
    payload = protocol.TextPayload(body="salut", reply_to=42)
    decoded = protocol.TextPayload.decode(payload.encode())
    assert decoded.body == "salut"
    assert decoded.reply_to == 42

    # Un message normal (sans réponse) garde reply_to = None.
    plain = protocol.TextPayload(body="normal")
    assert protocol.TextPayload.decode(plain.encode()).reply_to is None


def test_reaction_payload_roundtrip():
    payload = protocol.ReactionPayload(emoji="👍", target_id=7)
    decoded = protocol.ReactionPayload.decode(payload.encode())
    assert decoded.emoji == "👍"
    assert decoded.target_id == 7


def test_admin_signing_bytes_are_unambiguous():
    build = wire.admin_signing_bytes
    assert build("s", "n", 1, "room-password", "a|b", "c") != build("s", "n", 1, "room-password", "a", "b|c")
    assert build("s", "n", 1, "claim") != build("s", "n", 1, "reload")
    assert build("s", "n", 1, "claim") != build("s", "m", 1, "claim")


def test_hybrid_signature_requires_both_halves():
    identity = crypto.SigningIdentity()
    message = wire.admin_signing_bytes("s", "n", 1, "reload")
    signature = identity.sign(message)
    public = identity.public_key_bytes()
    assert _core.verify_signature(public, message, signature)
    assert not _core.verify_signature(public, message + b"x", signature)
    for index in (0, len(signature) - 1):  # Ed25519 puis ML-DSA
        altered = bytearray(signature)
        altered[index] ^= 1
        assert not _core.verify_signature(public, message, bytes(altered))


def test_access_token_differs_from_room_key():
    token = crypto.room_access_token("salon", "mot de passe")
    assert crypto.b64d(token) != crypto.Room.simple("salon", "mot de passe").secret.export()


