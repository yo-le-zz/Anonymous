"""Le vrai client face au code du microcontrôleur, exécuté sur PC.

Nécessite : cargo build --release --manifest-path firmware/Cargo.toml
"""

import json
import socket
import subprocess
import time
from pathlib import Path

import pytest
import requests
from websockets.sync.client import connect

from anonymous.client import crypto
from anonymous.report import from_wifi, redact

BINARY = Path(__file__).resolve().parents[1] / "firmware" / "target" / "release" / "anonymous-mcu-host"
pytestmark = pytest.mark.skipif(not BINARY.exists(), reason="simulateur du firmware non compilé")


@pytest.fixture
def board():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [BINARY, f"127.0.0.1:{port}"], env={"ANONYMOUS_DEBUG_TOKEN": "diag"}, stdout=subprocess.DEVNULL
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(f"{url}/health", timeout=1)
            break
        except requests.ConnectionError:
            time.sleep(0.05)
    yield url
    process.kill()
    process.wait()


def _message(url, identity, session_id, keyring, room="salon"):
    envelope = crypto.encrypt_message(keyring, b"bonjour", sender_key=identity.public_key_bytes())
    body = envelope.to_dict()
    body.pop("sender_key")
    body["signature"] = crypto.b64e(identity.sign(crypto.canonical_envelope_bytes(room, envelope)))
    return {**body, "session_id": session_id, "room": room, "room_password": "jeton"}


def test_client_and_firmware_interoperate(board):
    assert requests.get(f"{board}/server-info", timeout=5).json()["protocol_version"] == 4
    identity = crypto.SigningIdentity()
    session = requests.post(
        f"{board}/session", json={"public_key": crypto.b64e(identity.public_key_bytes())}, timeout=5
    ).json()
    assert requests.post(f"{board}/rooms", json={"name": "salon", "password": "jeton"}, timeout=5).ok
    listed = requests.get(f"{board}/rooms", timeout=5).json()["rooms"]
    assert listed == [{"name": "salon", "has_password": True}]
    keyring = crypto.EpochKeyring(crypto.Room.create_new())

    with connect(
        f"{board.replace('http', 'ws')}/ws?room=salon",
        additional_headers={"x-anonymous-room-password": "jeton"},
        proxy=None,
    ) as websocket:
        body = _message(board, identity, session["session_id"], keyring)
        response = requests.post(f"{board}/messages", json=body, timeout=5)
        assert response.status_code == 200, response.text
        event = json.loads(websocket.recv(timeout=5))
        assert event["type"] == "message_created"
        assert crypto.decrypt_message(keyring, crypto.Envelope.from_dict(event["envelope"])) == b"bonjour"

    stored = response.json()
    received = crypto.Envelope.from_dict(stored)
    assert crypto.verify_sender(stored["signed_room"], received)
    assert crypto.decrypt_message(keyring, received) == b"bonjour"

    # Rejeu, signature altérée et salon protégé.
    assert requests.post(f"{board}/messages", json=body, timeout=5).status_code == 409
    other = _message(board, identity, session["session_id"], keyring)
    forged = {**other, "signature": body["signature"]}
    assert requests.post(f"{board}/messages", json=forged, timeout=5).status_code == 401
    assert requests.get(f"{board}/messages?room=salon", timeout=5).status_code == 401


def test_hostile_requests_do_not_stop_the_board(board):
    host, port = board.removeprefix("http://").split(":")
    for payload in (b"garbage\r\n\r\n", b"POST /messages HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n",
                    b"GET / HTTP/1.1\r\n" + b"a" * 9000):
        with socket.create_connection((host, int(port)), timeout=5) as link:
            link.sendall(payload)
            link.recv(100)
    assert requests.get(f"{board}/health", timeout=5).ok


def test_wifi_report(board):
    report = from_wifi(board, "diag")
    assert "serveur prêt" in report
    assert "salon" not in report.split('"log"')[1]
    assert requests.get(f"{board}/debug/report", timeout=5).status_code == 401


def test_report_hides_secrets():
    assert "s3cret" not in redact("Wi-Fi mot de passe : s3cret\njeton: s3cret")
