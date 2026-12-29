"""Signature hybride Ed25519 + ML-DSA-65 d'une enveloppe.

    uv run python examples/signature.py
"""

from anonymous import _core
from anonymous.client import crypto

identity = crypto.SigningIdentity()
keyring = crypto.EpochKeyring(crypto.Room.create_new())
message = crypto.canonical_envelope_bytes("general", crypto.encrypt_message(keyring, b"signe"))
signature = identity.sign(message)

print("Taille de la signature :", len(signature), "octets")
print("Valide :", _core.verify_signature(identity.public_key_bytes(), message, signature))
