"""Salon actif, session éphémère et envoi signé."""

from __future__ import annotations

import threading

import requests

from anonymous.client import group
from anonymous.client import net
from anonymous.client import realtime, state, ui
from anonymous.client.config import Config
from anonymous.client.crypto import (
    EpochKeyring,
    Room,
    RotationPolicy,
    SigningIdentity,
    b64e,
    canonical_envelope_bytes,
    encrypt_message,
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
        state.mls = None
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

    channel = ensure_channel()
    if channel is not None:
        try:
            channel.sync()
        except (requests.RequestException, group.GroupError, RuntimeError) as error:
            ui.show_system_message(f"Groupe non rejoint pour l'instant : {error}")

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


def ensure_channel() -> group.Channel | None:
    """Canal MLS correspondant au serveur et au salon actifs."""
    with state.state_lock:
        base_url, room, name = state.server_url, state.current_room, state.current_room_name or "general"
        if base_url is None or room is None or state.session_id is None:
            state.mls = None
        elif state.mls is None or (state.mls.base_url, state.mls.name) != (base_url, name):
            state.mls = group.Channel(base_url, name, room)
        return state.mls


def current_session_id() -> str:
    with state.state_lock:
        if state.session_id is None:
            raise RuntimeError("aucune session : /connect d'abord.")
        return state.session_id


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


def _build_signed_body(plaintext: bytes, envelope_type: str) -> dict:
    """Chiffre puis signe avec l'identité de session courante."""
    with state.state_lock:
        sid = state.session_id
        identity = state.signing_identity
        room_name = state.current_room_name
        keyring = state.keyring

    if sid is None or identity is None or keyring is None:
        raise RuntimeError("aucune session ou salon actif — /connect puis /join.")

    room = room_name or "general"
    channel = ensure_channel()
    inner = channel.encrypt(plaintext) if channel else plaintext
    with state.state_lock:  # la session a pu être renouvelée entre-temps
        sid, identity = state.session_id, state.signing_identity
    envelope = encrypt_message(
        keyring, inner, envelope_type=envelope_type, sender_key=identity.public_key_bytes()
    )
    if channel:
        channel.remember(envelope.nonce, plaintext)
    body = envelope.to_dict()
    body.pop("sender_key")  # le serveur connaît déjà la clé de la session
    body["session_id"] = sid
    body["signature"] = b64e(identity.sign(canonical_envelope_bytes(room, envelope)))
    body["room"] = room
    body["room_password"] = state.store.get_access_token(room_name) if room_name else None
    return body


def send_payload(base_url: str, plaintext: bytes, envelope_type: str = "msg"):
    """POST /messages, avec un seul renouvellement de session sur 401."""
    for attempt in range(2):
        response = requests.post(
            f"{base_url}/messages",
            proxies=net.proxies(f"{base_url}/messages"),
            json=_build_signed_body(plaintext, envelope_type),
            headers=http_headers(),
            timeout=Config["network"]["connect_timeout_seconds"],
        )
        if response.status_code != 401 or attempt:
            break
        ui.show_system_message("Session expirée : renouvellement automatique...")
        establish_session(base_url)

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
