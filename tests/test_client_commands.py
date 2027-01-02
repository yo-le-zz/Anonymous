"""Parcours complet des commandes « / » contre un vrai serveur."""

import os
import socket
import subprocess
import sys
import time

import pytest
import requests

from anonymous.client import state, ui
from anonymous.client.commands import chat, dispatch, files
from anonymous.client.storage import ClientStore


def _wait(condition, timeout=20.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "délai dépassé"
        time.sleep(0.05)


def _contents():
    with state.messages_lock:
        return [str(m.get("content")) for m in state.messages]


@pytest.fixture
def server(tmp_path, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = tmp_path / "server.toml"
    config.write_text(
        f'[server]\nport = {port}\n[storage]\ndatabase = "{(tmp_path / "c.db").as_posix()}"\n'
        f'files = "{(tmp_path / "f").as_posix()}"\n'
    )
    process = subprocess.Popen(
        [sys.executable, "-m", "anonymous.server.cli", "--config", str(config)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(200):
        try:
            requests.get(f"{url}/health", timeout=1)
            break
        except requests.ConnectionError:
            time.sleep(0.05)

    for name, value in (
        ("store", ClientStore(tmp_path / "client")),
        ("messages", []),
        ("server_url", None),
        ("session_id", None),
        ("signing_identity", None),
        ("current_room", None),
        ("current_room_name", None),
        ("keyring", None),
        ("mls", None),
        ("screen", None),
    ):
        monkeypatch.setattr(state, name, value)
    yield url
    state.ws_generation += 1  # arrête le flux temps réel
    process.kill()
    process.wait()


def test_full_command_session(server, tmp_path, monkeypatch):
    run = dispatch.handle_command
    run(f"/connect {server}")
    run("/join salon une phrase secrete")
    assert state.mls is not None and state.mls.member is not None

    chat.send_text_message("bonjour à tous")
    _wait(lambda: "bonjour à tous" in _contents())
    run("/reply bien reçu")
    run("/react 1")
    _wait(lambda: any("bien reçu" in text for text in _contents()))

    source = tmp_path / "donnees.bin"
    source.write_bytes(os.urandom(2_500_000))
    run(f"/upload {source}")
    _wait(lambda: any("Fichier envoyé" in text for text in _contents()))

    target = tmp_path / "copie.bin"
    monkeypatch.setattr(ui, "_prompt_line", lambda *args, **kwargs: str(target))
    run("/download")
    _wait(lambda: any("Téléchargé" in text for text in _contents()))
    assert target.read_bytes() == source.read_bytes()

    for command in ("/search bonjour", "/verify 1", "/verify", "/server", "/room list",
                    "/nick 1 ami", "/notify on", "/help", "/room invite"):
        run(command)
    assert any("1 résultat" in text for text in _contents())
    assert any("Groupe MLS : 1 membre" in text for text in _contents())
    assert not any(text.startswith("Échec") for text in _contents())

    run("/room leave")
    run("/disconnect")
    assert state.mls is None and state.server_url is None
    assert files.uploads.load_pending() is None
