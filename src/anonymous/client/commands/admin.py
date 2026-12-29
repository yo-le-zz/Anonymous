"""/admin."""

from __future__ import annotations

import secrets
import time

import requests

from anonymous.client import net
from anonymous.client import session, state, ui
from anonymous.client.config import Config
from anonymous.client.crypto import b64e, room_access_token
from anonymous.common import wire

# ============================================================
# ADMINISTRATION ÉPHÉMÈRE (/admin) — voir docs/crypto.md
# ============================================================

def _admin_request(base_url: str, endpoint: str, extra_fields: dict, action: str, *params: str) -> dict:
    with state.state_lock:
        sid = state.session_id
        identity = state.signing_identity

    if sid is None or identity is None:
        raise RuntimeError("aucune session active — /connect d'abord.")

    nonce, timestamp = b64e(secrets.token_bytes(16)), int(time.time())
    signature = identity.sign(wire.admin_signing_bytes(sid, nonce, timestamp, action, *params))
    body = {
        "session_id": sid,
        "nonce": nonce,
        "timestamp": timestamp,
        "signature": b64e(signature),
        **extra_fields,
    }

    response = requests.post(
        f"{base_url}/{endpoint}", proxies=net.proxies(f"{base_url}/{endpoint}"),
        json=body,
        headers=session.http_headers(),
        timeout=Config["network"]["connect_timeout_seconds"],
    )
    response.raise_for_status()
    return response.json()


def handle_admin(args: list[str]) -> None:

    with state.state_lock:
        base_url = state.server_url

    if base_url is None:
        ui.show_system_message("Aucun serveur connecté.")
        return

    if not args:
        ui.show_system_message("Utilisation : /admin claim|reload|room-password [...]")
        return

    sub = args[0].lower()

    if sub == "claim":
        password = args[1] if len(args) > 1 else None
        try:
            _admin_request(base_url, "admin/claim", {"password": password}, "claim")
            state.is_admin = True
            ui.show_system_message(
                "Vous êtes désormais administrateur de ce serveur (le savoir "
                "reste local à ce client : personne d'autre n'en est informé)."
            )
        except requests.HTTPError as error:
            detail = error.response.text if error.response is not None else str(error)
            ui.show_system_message(f"Impossible de revendiquer le rôle admin : {detail}")
        return

    if sub == "reload":
        try:
            result = _admin_request(base_url, "admin/reload", {}, "reload")
            sections = result.get("reloaded_sections", [])
            ui.show_system_message(
                f"Configuration rechargée : {', '.join(sections) if sections else '(aucun changement)'}"
            )
        except requests.HTTPError as error:
            detail = error.response.text if error.response is not None else str(error)
            ui.show_system_message(f"Rechargement refusé : {detail}")
        return

    if sub == "room-password":
        if len(args) < 2:
            ui.show_system_message("Utilisation : /admin room-password <salon> [mot_de_passe]")
            return

        room_name = args[1]
        password = args[2] if len(args) > 2 else None
        token = room_access_token(room_name, password) if password else None

        try:
            result = _admin_request(
                base_url, "admin/rooms/password", {"room": room_name, "password": token},
                "room-password", room_name, token or "",
            )
            ui.show_system_message(
                f"Salon '{room_name}' : mot de passe "
                f"{'défini' if result['has_password'] else 'retiré'} (historique conservé)."
            )
        except requests.HTTPError as error:
            detail = error.response.text if error.response is not None else str(error)
            ui.show_system_message(f"Action refusée : {detail}")
        return

    ui.show_system_message(f"Sous-commande /admin inconnue : {sub}")


def set_room_ttl(room: str, ttl: int | None) -> None:
    with state.state_lock:
        base_url = state.server_url
    if base_url is None:
        ui.show_system_message("Aucun serveur connecté.")
        return
    try:
        _admin_request(
            base_url, "/admin/rooms/ttl", {"room": room, "ttl_seconds": ttl}, "room-ttl", room, str(ttl or 0)
        )
    except Exception as error:
        ui.show_system_message(f"Refusé (/admin claim d'abord) : {error}")
        return
    ui.show_system_message(f"Durée de vie de '{room}' mise à jour (nouveaux messages).")
