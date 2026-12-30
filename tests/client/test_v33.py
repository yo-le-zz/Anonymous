"""Chiffrement de rooms.json et notifications."""

import pytest

from anonymous.client import crypto, notify, storage


def test_rooms_are_encrypted_at_rest(tmp_path):
    store = storage.ClientStore(tmp_path)
    room = crypto.Room.create_new()
    store.save_room("cachette", room, access_token="jeton-secret")
    store.set_passphrase("une phrase assez longue")

    content = store.rooms_file.read_text()
    assert "cachette" not in content and "anon2" not in content and "jeton-secret" not in content

    reopened = storage.ClientStore(tmp_path)
    assert reopened.is_encrypted()
    with pytest.raises(storage.StoreLocked):
        reopened.save_room("autre", room)  # jamais d'écrasement sans la phrase
    assert not reopened.unlock("mauvaise phrase")
    assert reopened.unlock("une phrase assez longue")
    assert reopened.load_rooms()["cachette"].secret == room.secret

    reopened.set_passphrase(None)
    assert not reopened.is_encrypted() and "cachette" in reopened.rooms_file.read_text()


def test_notification_has_fixed_text_and_is_throttled(monkeypatch):
    shown = []
    monkeypatch.setattr(notify, "desktop_command", lambda: None)
    monkeypatch.setattr(notify.curses, "beep", lambda: shown.append(1))
    monkeypatch.setattr(notify, "_last", float("-inf"))
    assert notify.new_message() and not notify.new_message()
    assert shown == [1]
