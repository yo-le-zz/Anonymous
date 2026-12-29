"""Choix du proxy : tout hôte « .onion » passe par Tor.

`socks5h` fait résoudre le nom par le proxy : aucune requête DNS locale.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from anonymous.client.config import Config


def is_onion(url: str) -> bool:
    return (urlsplit(url).hostname or "").rstrip(".").endswith(".onion")


def proxy_for(url: str) -> str | None:
    """Proxy Tor à utiliser pour cette URL, ou `None` hors Tor."""
    network = Config["network"]
    if is_onion(url) or network["use_tor"]:
        return network["tor_proxy"]
    return None


def proxies(url: str) -> dict | None:
    """Argument `proxies` de `requests`."""
    proxy = proxy_for(url)
    return {"http": proxy, "https": proxy} if proxy else None
