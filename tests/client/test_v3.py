"""Authentification de l'auteur entre membres."""

import dataclasses

import pytest

from anonymous.client import crypto


def _signed(identity, keyring, room="salon"):
    envelope = crypto.encrypt_message(keyring, b"bonjour", sender_key=identity.public_key_bytes())
    signature = crypto.b64e(identity.sign(crypto.canonical_envelope_bytes(room, envelope)))
    return dataclasses.replace(envelope, signature=signature)


def test_member_verifies_the_author():
    identity = crypto.SigningIdentity()
    envelope = _signed(identity, crypto.EpochKeyring(crypto.Room.create_new()))
    assert crypto.verify_sender("salon", envelope) == crypto.key_fingerprint(identity.public_key_bytes())
    assert crypto.verify_sender("autre", envelope) is None
    assert crypto.verify_sender("salon", dataclasses.replace(envelope, signature="")) is None


def test_server_cannot_resign_with_its_own_key():
    keyring = crypto.EpochKeyring(crypto.Room.create_new())
    envelope = _signed(crypto.SigningIdentity(), keyring)
    server = crypto.SigningIdentity()
    forged = dataclasses.replace(envelope, sender_key=crypto.b64e(server.public_key_bytes()))
    forged = dataclasses.replace(
        forged, signature=crypto.b64e(server.sign(crypto.canonical_envelope_bytes("salon", forged)))
    )
    assert crypto.verify_sender("salon", forged)  # signature correcte...
    with pytest.raises(crypto.DecryptionError):  # ...mais le chiffrement la trahit
        crypto.decrypt_message(keyring, forged)
