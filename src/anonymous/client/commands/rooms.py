"""/join et /room."""

from __future__ import annotations

import requests

from anonymous.client.commands import admin, invite
from anonymous.client import net
from anonymous.client import session, state, ui
from anonymous.client.commands import chat
from anonymous.client.config import Config
from anonymous.client.crypto import (
    Room,
    finish_key_exchange,
    respond_key_exchange,
    room_access_token,
    start_key_exchange,
)

# ============================================================
# COMMANDE : /room
# ============================================================

def handle_join(args: list[str]) -> None:
    """Rejoint/crée un salon "simple" par nom (+ mot de passe optionnel
    du salon), SANS partage d'invitation hors bande — voir
    crypto.Room.simple() pour la limite de confidentialité que cela
    implique (le serveur peut recalculer le même secret, contrairement
    à /room new). Pratique pour un salon de groupe classique ; utilisez
    /room new si vous avez besoin d'une confidentialité garantie même
    contre le serveur."""

    if not args:
        ui.show_system_message("Utilisation : /join <salon> [mot_de_passe]")
        return

    with state.state_lock:
        base_url = state.server_url

    if base_url is None:
        ui.show_system_message("Aucun serveur connecté. /connect d'abord.")
        return

    ttl = None
    if len(args) > 1 and args[-1].startswith("ttl="):
        ttl = parse_duration(args[-1][4:])
        if ttl is None:
            ui.show_system_message("Durée invalide : ttl=30m, ttl=12h, ttl=7j (1 min à 365 j).")
            return
        args = args[:-1]

    name = args[0]
    password = " ".join(args[1:]) if len(args) > 1 else None

    try:
        response = requests.get(
            f"{base_url}/rooms", proxies=net.proxies(f"{base_url}/rooms"), headers=session.http_headers(),
            timeout=Config["network"]["connect_timeout_seconds"],
        )
        response.raise_for_status()
        rooms_payload = response.json()
    except requests.RequestException as error:
        ui.show_system_message(f"Impossible de contacter le serveur : {error}")
        return

    existing = None
    if rooms_payload.get("enabled", True):
        existing = next((r for r in rooms_payload.get("rooms", []) if r["name"] == name), None)

    if existing and existing["has_password"] and not password:
        ui.show_system_message(f"Le salon '{name}' est protégé : /join {name} <mot_de_passe>")
        return

    if existing is not None and not existing["has_password"] and password:
        ui.show_system_message(
            f"Le salon '{name}' est public (pas de mot de passe) — "
            "le mot de passe fourni sera ignoré pour la vérification serveur, "
            "mais changerait le secret de déchiffrement : ne le précisez pas."
        )
        return

    room = Room.simple(name, password)
    token = room_access_token(name, password) if password else None
    state.store.save_room(name, room, access_token=token)
    session.set_room(name, room)

    ui.show_system_message(f"Salon '{name}' rejoint. Empreinte : {room.fingerprint()}")
    ui.show_system_message(
        "⚠ Salon \"simple\" : le secret de chiffrement dérive du nom"
        + ("+mot de passe" if password else "")
        + ". Choisissez un mot de passe long, ou utilisez "
        "/room exchange pour une clé aléatoire (voir docs/crypto.md)."
    )

    if existing is None:
        try:
            requests.post(
                f"{base_url}/rooms", proxies=net.proxies(f"{base_url}/rooms"), json={"name": name, "password": token, "ttl_seconds": ttl},
                headers=session.http_headers(), timeout=Config["network"]["connect_timeout_seconds"],
            )
        except requests.RequestException:
            pass  # le salon sera de toute façon auto-créé au premier message si autorisé

    elif ttl:
        ui.show_system_message("Salon existant : sa durée de vie ne change pas (/room ttl, admin).")

    chat.fetch_history()


def parse_duration(text: str) -> int | None:
    units = {"s": 1, "m": 60, "h": 3600, "j": 86400}
    if len(text) < 2 or text[-1] not in units or not text[:-1].isdigit():
        return None
    seconds = int(text[:-1]) * units[text[-1]]
    return seconds if 60 <= seconds <= 365 * 86400 else None


def handle_room(args: list[str]) -> None:
    if not args:
        ui.show_system_message(
            "Utilisation : /room new|join|use|leave|list|password|exchange [...]"
        )
        return

    sub = args[0].lower()

    if sub == "leave":
        with state.state_lock:
            was_in_room = state.current_room_name

        if was_in_room is None:
            ui.show_system_message("Aucun salon actif.")
            return

        session._leave_current_room()
        ui.show_system_message(f"Salon '{was_in_room}' quitté.")
        return

    # /room new et /room join sont désormais de simples alias de /join
    # (voir handle_join) : un salon se crée ou se rejoint par
    # <nom> [mot_de_passe], sans invitation à partager hors bande. Plus
    # simple à utiliser, au prix de la limite de confidentialité
    # documentée dans docs/crypto.md §13 (le serveur connaît le nom et
    # le mot de passe, et pourrait donc recalculer le même secret) —
    # pour une confidentialité garantie même contre le serveur, utilisez
    # /room exchange à la place.
    if sub in ("new", "join"):
        if len(args) < 2:
            ui.show_system_message(f"Utilisation : /room {sub} <nom> [mot_de_passe]")
            return

        handle_join(args[1:])
        return

    if sub == "use":
        if len(args) < 2:
            ui.show_system_message("Utilisation : /room use <nom>")
            return

        rooms = state.store.load_rooms()
        room = rooms.get(args[1])

        if room is None:
            ui.show_system_message(f"Salon inconnu : {args[1]}")
            return

        session.set_room(args[1], room)
        ui.show_system_message(f"Salon actif : {args[1]} ({room.fingerprint()})")
        chat.fetch_history()
        return

    if sub == "password":
        if len(args) < 2:
            ui.show_system_message("Utilisation : /room password <nom> [mot_de_passe]")
            return

        name = args[1]
        password = args[2] if len(args) > 2 else None
        rooms = state.store.load_rooms()

        if name not in rooms:
            ui.show_system_message(
                f"Salon local inconnu : {name}. Utilisez /room new ou /room join d'abord."
            )
            return

        token = room_access_token(name, password) if password else None
        state.store.save_room(name, rooms[name], access_token=token)
        ui.show_system_message(
            f"Mot de passe de salon {'défini' if password else 'retiré'} pour '{name}' "
            "(mémorisé localement, jamais envoyé qu'au serveur concerné)."
        )
        return

    if sub == "list":
        rooms = state.store.load_rooms()

        if rooms:
            ui.show_system_message("Salons connus localement (secret de chiffrement) :")
            for name in rooms:
                marker = "*" if name == state.current_room_name else " "
                ui.show_system_message(f" {marker} {name}")
        else:
            ui.show_system_message("Aucun salon local enregistré.")

        with state.state_lock:
            base_url = state.server_url

        if base_url is None:
            ui.show_system_message("(Connectez-vous avec /connect pour voir les salons du serveur.)")
            return

        try:
            response = requests.get(
                f"{base_url}/rooms", proxies=net.proxies(f"{base_url}/rooms"),
                headers=session.http_headers(),
                timeout=Config["network"]["connect_timeout_seconds"],
            )
            response.raise_for_status()
            data = response.json()

            if not data.get("enabled", True):
                ui.show_system_message("Les salons sont désactivés sur ce serveur.")
                return

            server_rooms = data.get("rooms", [])
            if not server_rooms:
                ui.show_system_message("Aucun salon sur ce serveur pour l'instant.")
                return

            ui.show_system_message("Salons disponibles sur le serveur :")
            for room_info in server_rooms:
                lock = "🔒" if room_info["has_password"] else "  "
                ui.show_system_message(
                    f" {lock} {room_info['name']} — {room_info['message_count']} message(s)"
                )
            ui.show_system_message(
                "Pour rejoindre : /room join <nom> [mot_de_passe], ou /room use <nom> "
                "si vous avez déjà le secret localement."
            )
        except requests.RequestException as error:
            ui.show_system_message(f"Impossible de récupérer la liste des salons du serveur : {error}")
        return

    if sub == "ttl":
        duration = None if len(args) < 3 or args[2] == "0" else parse_duration(args[2])
        if len(args) < 3 or (args[2] != "0" and duration is None):
            ui.show_system_message("Utilisation : /room ttl <salon> <durée|0>")
            return
        admin.set_room_ttl(args[1], duration)
        return

    if sub == "invite":
        invite.handle_room_invite(args[1:])
        return

    if sub == "import":
        invite.handle_room_import(args[1:])
        return

    if sub == "exchange":
        handle_room_exchange(args[1:])
        return

    ui.show_system_message(f"Sous-commande /room inconnue : {sub}")


def handle_room_exchange(args: list[str]) -> None:
    """Échange hybride X25519 + ML-KEM-768. Les codes, trop longs pour être
    recopiés, sont écrits dans des fichiers à transmettre par un autre canal."""
    action = args[0] if args else "start"

    if action == "start":
        exchange = start_key_exchange()
        with state.state_lock:
            state.pending_exchange = exchange
        path = state.store.save_exchange_code("demande", exchange.code())
        ui.show_system_message(f"Envoyez ce fichier à votre correspondant : {path}")
        ui.show_system_message("Il fera : /room exchange respond <fichier> [nom]")
        return

    if action not in ("respond", "finish") or len(args) < 2:
        ui.show_system_message("Utilisation : /room exchange start|respond <fichier>|finish <fichier> [nom]")
        return

    name = args[2] if len(args) > 2 else "default"
    try:
        code = state.store.read_exchange_code(args[1])
        if action == "respond":
            room, reply = respond_key_exchange(code)
            path = state.store.save_exchange_code("reponse", reply)
            ui.show_system_message(f"Renvoyez ce fichier à l'initiateur : {path}")
        else:
            with state.state_lock:
                pending = state.pending_exchange
            if pending is None:
                ui.show_system_message("Aucun échange en cours : /room exchange start d'abord.")
                return
            room = finish_key_exchange(pending, code)
            with state.state_lock:
                state.pending_exchange = None
    except (OSError, ValueError) as error:
        ui.show_system_message(f"Échange impossible : {error}")
        return

    state.store.save_room(name, room)
    session.set_room(name, room)
    ui.show_system_message(f"Salon '{name}' établi. Comparez l'empreinte de vive voix : {room.fingerprint()}")
