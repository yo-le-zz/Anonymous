"""Salon actif, session éphémère et envoi signé."""

from __future__ import annotations

import threading

import requests

from anonymous.client import net
from anonymous.client import realtime, state, ui
from anonymous.client.config import Config
from anonymous.client.crypto import (
    Envelope,
    EpochKeyring,
    Room,
    RotationPolicy,
    SigningIdentity,
    b64e,
    canonical_envelope_bytes,
)
from anonymous.common.wire import ROOM_PASSWORD_HEADER

# ============================================================
# UTILITAIRES D'ÉTAT
# ============================================================

def _leave_current_room() -> None:
    """Quitte le salon actif sans se déconnecter du serveur : repasse
    en état "aucun salon actif" (voir prepare_incoming, qui affiche
    alors '[aucun salon actif...]' pour tout message reçu entre temps).
    Bascule `ws_generation` comme set_room() pour invalider proprement
    le thread WebSocket abonné à l'ancien salon — sans ça, il resterait
    abonné à un salon qu'on vient pourtant de quitter."""


    with state.state_lock:
        state.current_room_name = None
        state.current_room = None
        state.keyring = None
        state.ws_generation += 1

    with state.messages_lock:
        state.messages.clear()
    with state.reactions_lock:
        state.reactions_by_target.clear()
    with state._seen_reaction_ids_lock:
        state._seen_reaction_ids.clear()


def set_room(name: str, room: Room) -> None:

    with state.state_lock:
        state.current_room_name = name
        state.current_room = room
        state.keyring = EpochKeyring(
            room,
            RotationPolicy(
                max_messages=Config.get("crypto", {}).get("key_rotation_messages", 100),
                max_seconds=Config.get("crypto", {}).get("key_rotation_seconds", 3600),
            ),
        )
        # Le WebSocket est abonné à UN SEUL salon à la fois (voir
        # docs/crypto.md) : changer de salon actif invalide la
        # connexion en cours et force une reconnexion abonnée au
        # nouveau salon, sinon les messages temps réel du nouveau
        # salon ne seraient jamais reçus.
        should_reconnect = state.server_url is not None
        state.ws_generation += 1
        my_generation = state.ws_generation

    if should_reconnect:
        threading.Thread(
            target=realtime.websocket_listener, args=(my_generation,), daemon=True
        ).start()


def room_headers(room_name: str | None) -> dict:
    """En-têtes HTTP, avec le jeton du salon (jamais dans l'URL)."""
    headers = dict(http_headers())
    token = state.store.get_access_token(room_name) if room_name else None
    if token:
        headers[ROOM_PASSWORD_HEADER] = token
    return headers


def http_headers() -> dict:
    if state.auth_token:
        return {"Authorization": f"Bearer {state.auth_token}"}
    return {}


# ============================================================
# RÉSEAU — HTTP
# ============================================================

def establish_session(base_url: str) -> None:
    """Génère une nouvelle identité de signature Ed25519 EN MÉMOIRE
    (jamais persistée) et l'enregistre auprès du serveur pour obtenir
    un nouveau session_id + un nouveau numéro "Anonymous #XXXXXX".

    Appelée à chaque `/connect` et automatiquement en cas
    d'expiration de session détectée par le serveur : dans les deux
    cas, une IDENTITÉ VISUELLE NOUVELLE est obtenue, jamais l'ancienne
    restaurée."""


    identity = SigningIdentity()

    response = requests.post(
        f"{base_url}/session", proxies=net.proxies(f"{base_url}/session"),
        json={"public_key": b64e(identity.public_key_bytes())},
        headers=http_headers(),
        timeout=Config["network"]["connect_timeout_seconds"],
    )
    response.raise_for_status()
    data = response.json()

    with state.state_lock:
        state.signing_identity = identity
        state.session_id = data["session_id"]
        state.is_admin = False
        state.own_anonymous_number = data["anonymous_number"]

    ui.show_system_message(f"Identité de session : Anonymous #{state.own_anonymous_number:06d}")


def _build_signed_body(envelope: Envelope) -> dict:
    with state.state_lock:
        sid = state.session_id
        identity = state.signing_identity
        room_name = state.current_room_name

    if sid is None or identity is None:
        raise RuntimeError("aucune session active — /connect d'abord.")

    signature = identity.sign(canonical_envelope_bytes(room_name or "general", envelope))

    body = envelope.to_dict()
    body["session_id"] = sid
    body["signature"] = b64e(signature)
    body["room"] = room_name or "general"
    body["room_password"] = state.store.get_access_token(room_name) if room_name else None
    return body


def post_signed_envelope(base_url: str, envelope: Envelope):
    """POST /messages avec preuve de session, et renouvellement
    automatique et transparent de la session si le serveur la
    considère expirée/inconnue (401) — une seule tentative de reprise,
    pour ne jamais boucler indéfiniment."""

    body = _build_signed_body(envelope)

    response = requests.post(
        f"{base_url}/messages", proxies=net.proxies(f"{base_url}/messages"),
        json=body,
        headers=http_headers(),
        timeout=Config["network"]["connect_timeout_seconds"],
    )

    if response.status_code == 401:
        ui.show_system_message("Session expirée : renouvellement automatique...")
        establish_session(base_url)
        body = _build_signed_body(envelope)
        response = requests.post(
            f"{base_url}/messages", proxies=net.proxies(f"{base_url}/messages"),
            json=body,
            headers=http_headers(),
            timeout=Config["network"]["connect_timeout_seconds"],
        )

    response.raise_for_status()
    return response


def do_login(base_url: str, password: str) -> str:
    response = requests.post(
        f"{base_url}/auth/login", proxies=net.proxies(f"{base_url}/auth/login"),
        json={"password": password},
        timeout=Config["network"]["connect_timeout_seconds"],
    )
    response.raise_for_status()
    return response.json()["token"]
