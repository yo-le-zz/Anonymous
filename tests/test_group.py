"""Groupe MLS de bout en bout, contre le serveur complet et le relais microcontrôleur."""

import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

from anonymous.client import crypto, group, state

ROOT = Path(__file__).resolve().parents[1]
MCU = ROOT / "firmware" / "target" / "release" / "anonymous-mcu-host"


@pytest.fixture(params=["serveur", "microcontrôleur"])
def relay(request, tmp_path, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    if request.param == "serveur":
        config = tmp_path / "server.toml"
        config.write_text(
            f'[server]\nport = {port}\n[storage]\ndatabase = "{(tmp_path / "c.db").as_posix()}"\n'
            f'files = "{(tmp_path / "f").as_posix()}"\n'
        )
        command = [sys.executable, "-m", "anonymous.server.cli", "--config", str(config)]
    else:
        if not MCU.exists():
            pytest.skip("simulateur du firmware non compilé")
        command = [str(MCU), f"127.0.0.1:{port}"]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(200):
        try:
            requests.get(f"{url}/health", timeout=1)
            break
        except requests.ConnectionError:
            time.sleep(0.05)

    identity = crypto.SigningIdentity()
    session = requests.post(
        f"{url}/session", json={"public_key": crypto.b64e(identity.public_key_bytes())}, timeout=5
    ).json()
    monkeypatch.setattr(state, "session_id", session["session_id"])
    monkeypatch.setattr(state, "auth_token", None)
    monkeypatch.setattr(state.store, "get_access_token", lambda name: None)
    yield url
    process.kill()
    process.wait()


def test_group_lifecycle(relay, monkeypatch):
    room = crypto.Room.simple("salon", "une phrase secrète")
    alice, bob = group.Channel(relay, "salon", room), group.Channel(relay, "salon", room)

    before = alice.encrypt(b"avant l'arrivee de bob")
    bob.sync()
    with pytest.raises(crypto.DecryptionError):  # confidentialité vers le passé
        bob.decrypt("n0", before)

    assert bob.decrypt("n1", alice.encrypt(b"salut bob")) == b"salut bob"
    reply = bob.encrypt(b"salut alice")
    assert alice.decrypt("n2", reply) == b"salut alice"
    assert alice.decrypt("n2", reply) == b"salut alice"  # relecture depuis le cache

    carol = group.Channel(relay, "salon", room)
    carol.sync()
    message = alice.encrypt(b"bienvenue")
    assert carol.decrypt("n3", message) == bob.decrypt("n3", message) == b"bienvenue"

    monkeypatch.setattr(group, "ROTATE_EVERY", 1)
    for index in range(4):
        rotated = bob.encrypt(b"rotation")
        assert alice.decrypt(f"r{index}", rotated) == carol.decrypt(f"r{index}", rotated) == b"rotation"
    assert alice.member.epoch == bob.member.epoch > 2
    assert alice.member.fingerprint() == bob.member.fingerprint()


def test_wrong_password_cannot_join(relay):
    group.Channel(relay, "salon", crypto.Room.simple("salon", "la bonne phrase")).sync()
    intruder = group.Channel(relay, "salon", crypto.Room.simple("salon", "mauvaise"))
    with pytest.raises(group.GroupError):
        intruder.sync()


def test_old_messages_do_not_trigger_a_request_each(relay, monkeypatch):
    room = crypto.Room.simple("salon", "une phrase secrète")
    alice = group.Channel(relay, "salon", room)
    old = [alice.encrypt(b"ancien") for _ in range(5)]
    late = group.Channel(relay, "salon", room)
    late.sync()

    fetches = []
    monkeypatch.setattr(late, "sync", lambda: fetches.append(1))
    for index, blob in enumerate(old):
        with pytest.raises(crypto.DecryptionError):
            late.decrypt(f"old{index}", blob)
    assert fetches == []

