"""/connect et /disconnect."""

from __future__ import annotations

import threading
from urllib.parse import urlsplit

import requests

from anonymous.client import net
from anonymous.client import realtime, session, state, ui
from anonymous.client.commands import chat
from anonymous.client.config import Config
from anonymous.client.protocol import is_insecure, normalize_server_url
from anonymous.common.wire import PROTOCOL_VERSION

# ============================================================
# COMMANDE : /connect
# ============================================================

def handle_connect(args: list[str]) -> None:

    if not args:
        ui.show_system_message("Utilisation : /connect http://host:port [mot_de_passe]")
        return

    try:
        url = normalize_server_url(args[0])
    except ValueError as error:
        ui.show_system_message(str(error))
        return

    if is_insecure(url) and not net.is_onion(url) and urlsplit(url).hostname not in ("localhost", "127.0.0.1", "::1"):
        ui.show_system_message(
            "⚠ Connexion en HTTP (non chiffré au niveau transport). "
            "Utilisez https:// derrière un reverse proxy sur un réseau non fiable."
        )

    token = None

    try:
        info = requests.get(
            f"{url}/server-info", proxies=net.proxies(f"{url}/server-info"),
            timeout=Config["network"]["connect_timeout_seconds"],
        )

        if info.ok and info.json().get("protocol_version") != PROTOCOL_VERSION:
            ui.show_system_message("Serveur incompatible : un serveur Anonymous v3 est requis.")
            return

        if info.status_code == 401 or (info.ok and info.json().get("auth_required")):
            password = " ".join(args[1:]) or None

            if password is None:
                ui.show_system_message(
                    "Ce serveur demande un mot de passe : /connect URL mot_de_passe"
                )
                return

            token = session.do_login(url, password)

    except requests.RequestException as error:
        ui.show_system_message(f"Impossible de joindre le serveur : {error}")
        return

    with state.state_lock:
        state.server_url = url
        state.auth_token = token
        state.ws_generation += 1
        my_generation = state.ws_generation

    ui.show_system_message(f"Connecté à {url}")

    try:
        session.establish_session(url)
    except requests.RequestException as error:
        ui.show_system_message(f"Impossible d'établir une session (identité) : {error}")
        return

    chat.fetch_history()

    thread = threading.Thread(
        target=realtime.websocket_listener, args=(my_generation,), daemon=True
    )
    thread.start()


def handle_disconnect() -> None:

    with state.state_lock:
        state.server_url = None
        state.auth_token = None
        state.ws_generation += 1
        # La session éphémère disparaît immédiatement de la mémoire :
        # elle n'a plus de sens sans serveur associé, et on ne veut
        # jamais la réutiliser telle quelle lors d'une reconnexion.
        state.signing_identity = None
        state.session_id = None
        state.own_anonymous_number = None
        state.is_admin = False
        state.mls = None  # clés de groupe et textes déchiffrés oubliés

    ui.show_system_message("Déconnecté.")
