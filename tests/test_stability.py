"""Régressions trouvées pendant la stabilisation."""

import re
from pathlib import Path

import pytest

from anonymous.client import state, ui
from anonymous.client.commands import connection, dispatch
from anonymous.server.ratelimit import SlidingWindowLimiter

CLIENT = Path(__file__).resolve().parents[1] / "src" / "anonymous" / "client"


@pytest.mark.parametrize("command", ["/admin claim", "/reply 5 x", "/react", "/join x"])
def test_a_failing_command_never_closes_the_client(command, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("serveur coupé")

    shown = []
    for module in (dispatch.admin, dispatch.chat, dispatch.rooms):
        for name in ("handle_admin", "handle_reply", "handle_react", "handle_join"):
            if hasattr(module, name):
                monkeypatch.setattr(module, name, boom)
    monkeypatch.setattr(ui, "show_system_message", shown.append)

    assert dispatch.handle_command(command) is False
    assert "Échec" in shown[-1]


def test_every_command_shown_to_the_user_exists():
    for path in CLIENT.rglob("*.py"):
        assert not re.search(r"/room (new|join)\b[^|]", path.read_text(encoding="utf-8")) or path.name == "rooms.py"
    for name, *_ in state.COMMAND_HELP:
        assert f'"{name}"' in (CLIENT / "commands" / "dispatch.py").read_text(encoding="utf-8")


def test_disconnect_forgets_group_state(monkeypatch):
    monkeypatch.setattr(ui, "show_system_message", lambda text: None)
    monkeypatch.setattr(state, "mls", object())
    connection.handle_disconnect()
    assert state.mls is None


def test_rate_limiter_does_not_keep_idle_keys(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("anonymous.server.ratelimit.time.monotonic", lambda: now[0])
    limiter = SlidingWindowLimiter(max_events=5, window_seconds=10)
    for index in range(100):
        limiter.allow(f"ip-{index}")
    now[0] += 100
    limiter.allow("nouvelle")
    assert list(limiter._events) == ["nouvelle"]


def test_passwords_may_contain_spaces(monkeypatch):
    seen = []
    monkeypatch.setattr(ui, "show_system_message", lambda text: None)
    monkeypatch.setattr(state, "server_url", "http://127.0.0.1:1")
    monkeypatch.setattr(state, "signing_identity", object())
    monkeypatch.setattr(dispatch.admin, "_admin_request", lambda *a, **k: seen.append(a) or {})
    dispatch.handle_command("/admin claim une phrase avec espaces")
    assert "une phrase avec espaces" in str(seen)
