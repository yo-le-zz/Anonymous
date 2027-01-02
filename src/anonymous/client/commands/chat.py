"""Messages, historique, /nick, /react et /reply."""

from __future__ import annotations

import requests

from anonymous.client import view
from anonymous.client import net
from anonymous.client import incoming, session, state, ui
from anonymous.client.config import Config
from anonymous.client.crypto import key_fingerprint
from anonymous.client.protocol import ReactionPayload, TextPayload


def send_text_message(text: str) -> None:
    with state.state_lock:
        active_keyring = state.keyring
        base_url = state.server_url

    if base_url is None:
        ui.show_system_message("Aucun serveur connecté. /connect URL")
        return

    if active_keyring is None:
        ui.show_system_message("Aucun salon actif. /join <salon> [mot_de_passe].")
        return

    response = session.send_payload(base_url, TextPayload(body=text).encode())

    # Affichage immédiat : on n'attend pas la diffusion WebSocket pour
    # montrer son propre message (celle-ci reste le mécanisme normal
    # pour les AUTRES clients, et reste utilisée en repli si jamais
    # elle n'était pas déjà affichée — la déduplication par id dans
    # `add_local_message` rend les deux chemins sûrs ensemble).
    try:
        ui.add_local_message(incoming.prepare_incoming(response.json()))
    except Exception:
        pass


def fetch_history(limit: int = 50) -> None:
    with state.state_lock:
        base_url = state.server_url
        room_name = state.current_room_name

    if base_url is None:
        return

    try:
        response = requests.get(
            f"{base_url}/messages", proxies=net.proxies(f"{base_url}/messages"),
            params={
                "limit": limit,
                "room": room_name or "general",
            },
            headers=session.room_headers(room_name),
            timeout=Config["network"]["connect_timeout_seconds"],
        )
        response.raise_for_status()

        history = response.json()["messages"]
        prepared = [incoming.prepare_incoming(item) for item in history]

        # Bug réel découvert pendant le scan : `room_seq` repart de 1
        # dans CHAQUE salon (voir docs/crypto.md) — sans vider l'état
        # de réactions ici, une réaction agrégée sur le message #3 du
        # salon précédent continuait de s'afficher par erreur sur le
        # message #3 du nouveau salon (même numéro, salon différent).
        with state.messages_lock:
            state.messages.clear()
        with state.reactions_lock:
            state.reactions_by_target.clear()
        with state._seen_reaction_ids_lock:
            state._seen_reaction_ids.clear()

        # Second bug réel découvert pendant le scan : l'historique
        # était jusqu'ici ajouté DIRECTEMENT à `messages` (extend), ce
        # qui contournait complètement `add_local_message` — une
        # réaction présente dans l'historique (reconnexion, /room use
        # puis retour) s'affichait donc comme sa PROPRE ligne de
        # discussion ("👍 en réaction à #3") au lieu d'être agrégée
        # à côté du message ciblé. En repassant par
        # `add_local_message`, l'historique suit exactement le même
        # chemin que les messages reçus en direct.
        for entry in prepared:
            ui.add_local_message(entry)

    except Exception as error:
        ui.show_system_message(f"Erreur de récupération de l'historique : {error}")


# ============================================================
# PSEUDOS LOCAUX (/nick) — jamais envoyés au serveur
# ============================================================

def handle_nick(args: list[str]) -> None:
    if not args:
        if state.local_nicknames:
            ui.show_system_message("Pseudos locaux définis pour cette session :")
            for number, (name, color) in state.local_nicknames.items():
                ui.show_system_message(f"  #{number:06d} -> {name} ({color})")
        else:
            ui.show_system_message("Aucun pseudo local défini. Utilisation : /nick <numéro> <nom> [couleur]")
        return

    if len(args) < 2:
        ui.show_system_message("Utilisation : /nick <numéro> <nom> [couleur]")
        ui.show_system_message(f"Couleurs disponibles : {', '.join(state.NICKNAME_COLORS)}")
        return

    try:
        number = int(args[0].lstrip("#"))
    except ValueError:
        ui.show_system_message("Le numéro doit être celui affiché, ex: /nick 591679 Alice")
        return

    color = args[-1].lower() if len(args) > 2 and args[-1].lower() in state.NICKNAME_COLORS else "white"
    name_parts = args[1:-1] if len(args) > 2 and args[-1].lower() in state.NICKNAME_COLORS else args[1:]
    name = " ".join(name_parts)

    state.local_nicknames[number] = (name, color)
    ui.show_system_message(
        f"Pseudo local défini : #{number:06d} -> {name} ({color}). "
        "Uniquement visible par vous, jamais envoyé au serveur, "
        "et sans effet la prochaine session (le numéro change à chaque connexion)."
    )


# ============================================================
# RÉACTIONS ET RÉPONSES (chiffrées, comme un message normal)
# ============================================================

def handle_react(args: list[str]) -> None:
    if not args:
        ui.show_system_message(
            "Réactions rapides : /react <numéro> [id]  (id omis = dernier message)"
        )
        for index, (emoji, label) in enumerate(state.EMOJI_PRESETS, start=1):
            ui.show_system_message(f"  {index}. {emoji}  {label}")
        ui.show_system_message("Ou directement un emoji : /react 😀 [id]")
        return

    with state.state_lock:
        active_keyring = state.keyring
        base_url = state.server_url

    if base_url is None or active_keyring is None:
        ui.show_system_message("Aucun serveur/salon actif.")
        return

    first = args[0]

    if first.isdigit() and 1 <= int(first) <= len(state.EMOJI_PRESETS):
        emoji = state.EMOJI_PRESETS[int(first) - 1][0]
    else:
        emoji = first

    target_id = None
    if len(args) > 1:
        candidate = args[1].lstrip("#")
        if candidate.isdigit():
            target_id = int(candidate)

    if target_id is None:
        target_id = ui._last_room_seq()

    if target_id is None:
        ui.show_system_message("Aucun message disponible auquel réagir pour l'instant.")
        return

    payload = ReactionPayload(emoji=emoji, target_id=target_id)

    try:
        response = session.send_payload(base_url, payload.encode(), "reaction")
        ui.add_local_message(incoming.prepare_incoming(response.json()))
    except requests.HTTPError as error:
        detail = error.response.text if error.response is not None else str(error)
        ui.show_system_message(f"Réaction refusée : {detail}")


def handle_reply(args: list[str]) -> None:
    if not args:
        ui.show_system_message("Utilisation : /reply [id] <texte>  (id omis = dernier message)")
        return

    with state.state_lock:
        active_keyring = state.keyring
        base_url = state.server_url

    if base_url is None or active_keyring is None:
        ui.show_system_message("Aucun serveur/salon actif.")
        return

    target_id = None
    text_args = args

    first_candidate = args[0].lstrip("#")
    if first_candidate.isdigit() and len(args) > 1:
        target_id = int(first_candidate)
        text_args = args[1:]

    if target_id is None:
        target_id = ui._last_room_seq()

    if target_id is None:
        ui.show_system_message("Aucun message disponible auquel répondre pour l'instant.")
        return

    if not text_args:
        ui.show_system_message("Utilisation : /reply [id] <texte>")
        return

    text = " ".join(text_args)
    payload = TextPayload(body=text, reply_to=target_id)

    try:
        response = session.send_payload(base_url, payload.encode())
        ui.add_local_message(incoming.prepare_incoming(response.json()))
    except requests.HTTPError as error:
        detail = error.response.text if error.response is not None else str(error)
        ui.show_system_message(f"Réponse refusée : {detail}")


def handle_verify(args: list[str]) -> None:
    """Empreinte de la clé d'un auteur, à comparer par un autre canal."""
    if not args:
        with state.state_lock:
            identity = state.signing_identity
        if identity is None:
            ui.show_system_message("Aucune session active.")
            return
        ui.show_system_message(f"Votre empreinte : {key_fingerprint(identity.public_key_bytes())}")
        if state.mls is not None:
            ui.show_system_message(state.mls.describe())
        return

    reference = args[0].lstrip("#")
    with state.messages_lock:
        entry = next((m for m in state.messages if str(m.get("room_seq")) == reference), None)
    if entry is None or not entry.get("sender"):
        ui.show_system_message("Message introuvable : /verify <numéro>")
        return
    ui.show_system_message(f"{entry['display_name']} : {entry['sender']}")


def handle_search(args: list[str]) -> None:
    query = " ".join(args)
    if not query:
        ui.show_system_message("Utilisation : /search <texte>")
        return
    with state.messages_lock:
        found = view.search(list(state.messages), query)
    ui.show_system_message(f"{len(found)} résultat(s) pour « {query} » (messages chargés seulement) :")
    for line in found:
        ui.show_system_message(line)
