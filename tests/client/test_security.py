"""Entrées hostiles venant des pairs, du serveur ou d'une ancienne version."""

import json

import pytest

from anonymous.client import crypto, framing, media, storage
from anonymous.client.protocol import FileMetadataPayload
from anonymous.client.text import clean, safe_filename


@pytest.mark.parametrize("name", ["../../.bashrc", "/etc/passwd", "C:\\Windows\\x.dll", "a/../..", "CON.txt"])
def test_peer_filename_cannot_leave_the_download_folder(name):
    result = safe_filename(name)
    assert "/" not in result and "\\" not in result
    assert result not in ("", ".", "..") and not result.startswith(".")
    assert result.upper() != "CON.TXT"


def test_control_sequences_are_removed():
    assert clean("a\x1b[31mb\u202ec\nd") == "a[31mbc d"


def test_oversized_frame_is_refused_before_buffering():
    with pytest.raises(ValueError):
        list(framing.unframe_stream([b"\xff\xff\xff\xff"]))


def test_download_limit_leaves_no_partial_file(tmp_path):
    with pytest.raises(ValueError):
        media.save_stream_to_path(iter([b"x" * 10, b"x" * 10]), tmp_path / "f", max_bytes=15)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("data", [b"[]", b"42", b"{}", json.dumps({"file_id": "../x"}).encode()])
def test_malformed_file_metadata_is_rejected(data):
    with pytest.raises(KeyError):
        FileMetadataPayload.decode(data)


def test_legacy_plaintext_password_is_dropped(tmp_path):
    store = storage.ClientStore(tmp_path)
    store.rooms_file.write_text(json.dumps({"old": {"invite": "anon1:a:b", "server_password": "clair"}}))
    store.save_room("new", crypto.Room.create_new())
    assert "clair" not in store.rooms_file.read_text()
