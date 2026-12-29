"""Alice et Bob établissent un salon (X25519 + ML-KEM-768), sans serveur.

    uv run python examples/hybrid_exchange.py
"""

from anonymous.client import crypto

alice = crypto.start_key_exchange()
bob_room, reply = crypto.respond_key_exchange(alice.code())
alice_room = crypto.finish_key_exchange(alice, reply)

envelope = crypto.encrypt_message(crypto.EpochKeyring(alice_room), "salut Bob".encode())
print(crypto.decrypt_message(crypto.EpochKeyring(bob_room), envelope).decode())
print("Empreintes identiques :", alice_room.fingerprint() == bob_room.fingerprint())
