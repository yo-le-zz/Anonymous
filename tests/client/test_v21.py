"""Fonctions 2.1 : QR code et Tor."""

import pytest

from anonymous.client import crypto, net, qr


def test_rendered_qr_is_scannable():
    zxingcpp = pytest.importorskip("zxingcpp")
    invite = crypto.Room.create_new().to_invite()
    pixels = {"█": (255, 255), "▀": (255, 0), "▄": (0, 255), " ": (0, 0)}
    rows = []
    for line in qr.render(invite):
        for half in (0, 1):
            row = bytes(pixels[c][half] for c in line for _ in range(4))
            rows += [row] * 4
    image = memoryview(b"".join(rows)).cast("B", (len(rows), len(rows[0])))
    assert [code.text for code in zxingcpp.read_barcodes(image)] == [invite]


def test_onion_always_goes_through_tor():
    url = "http://abcdef.onion"
    assert net.proxy_for(url).startswith("socks5h://")
    assert net.proxies(url)["http"] == net.proxy_for(url)


def test_clearnet_is_direct_unless_requested(monkeypatch):
    assert net.proxy_for("https://onion.example.org") is None
    monkeypatch.setitem(net.Config["network"], "use_tor", True)
    assert net.proxy_for("https://example.org").startswith("socks5h://")
