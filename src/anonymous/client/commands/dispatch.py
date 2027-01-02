"""Aiguillage des commandes."""

from __future__ import annotations

import requests

from anonymous.client import state, ui
from anonymous.client.commands import admin, chat, connection, files, rooms

# ============================================================
# COMMANDES
# ============================================================

def handle_command(command: str) -> bool:
    """`True` si le programme doit se fermer. Aucune erreur d'une commande
    (serveur coupé, refus, fichier illisible) ne doit fermer le client."""
    try:
        return _dispatch(command)
    except requests.RequestException as error:
        response = getattr(error, "response", None)
        detail = response.text[:200] if response is not None else "serveur injoignable."
        ui.show_system_message(f"Échec : {detail}")
    except Exception as error:
        ui.show_system_message(f"Échec de la commande : {error}")
    return False


def _dispatch(command: str) -> bool:
    parts = command.split(" ")
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd == "/help":
        ui.show_system_message("/connect URL [password]   se connecter à un serveur")
        ui.show_system_message("/disconnect               se déconnecter")
        ui.show_system_message("/server                   afficher l'état de connexion")
        ui.show_system_message("/join salon [mot_de_passe]  rejoindre/créer un salon simple")
        ui.show_system_message("/room use|leave|list|password         gérer les salons")
        ui.show_system_message("/room invite|import                   inviter par QR code")
        ui.show_system_message("/room exchange start|respond|finish   échange post-quantique")
        ui.show_system_message("/upload chemin            envoyer un fichier chiffré")
        ui.show_system_message("/download [id]            télécharger un fichier (dernier par défaut)")
        ui.show_system_message("/react [numéro|emoji] [id]   réagir (dernier message par défaut)")
        ui.show_system_message("/reply [id] texte         répondre (dernier message par défaut)")
        ui.show_system_message("/nick numéro nom [couleur]  pseudo local (jamais envoyé)")
        ui.show_system_message("/admin claim|reload|room-password   administration éphémère")
        ui.show_system_message("/notify on|off               bip et bulle sans contenu")
        ui.show_system_message("/search <texte>             chercher ; Page préc./suiv. pour défiler")
        ui.show_system_message("/verify [numéro]            empreinte de la clé d'un auteur")
        ui.show_system_message("/upload resume|abandon     reprendre un envoi interrompu")
        ui.show_system_message("/room ttl <salon> <durée>   durée de vie (administrateur)")
        ui.show_system_message("/quit                     quitter")
        ui.show_system_message("texte + Entrée            envoyer un message")
        return False

    if cmd in ("/quit", "/exit"):
        return True

    if cmd == "/connect":
        connection.handle_connect(args)
        return False

    if cmd == "/disconnect":
        connection.handle_disconnect()
        return False

    if cmd == "/server":
        with state.state_lock:
            ui.show_system_message(f"Serveur : {state.server_url or '(aucun)'}")
            ui.show_system_message(f"Salon actif : {state.current_room_name or '(aucun)'}")
            ui.show_system_message(f"Authentifié : {'oui' if state.auth_token else 'non'}")
            ui.show_system_message(
                "Identité de session : "
                + (f"Anonymous #{state.own_anonymous_number:06d}" if state.own_anonymous_number else "(aucune)")
            )
            ui.show_system_message(f"Administrateur (local uniquement) : {'oui' if state.is_admin else 'non'}")
        return False

    if cmd == "/room":
        rooms.handle_room(args)
        return False

    if cmd == "/join":
        rooms.handle_join(args)
        return False

    if cmd == "/upload":
        if not args:
            ui.show_system_message("Utilisation : /upload chemin_du_fichier | resume | abandon")
        elif args == ["resume"]:
            files.handle_resume()
        elif args == ["abandon"]:
            files.handle_abandon()
        else:
            files.handle_upload(" ".join(args))
        return False

    if cmd == "/download":
        # Accepte : aucun argument (dernier fichier reçu), un numéro
        # #N (room_seq, celui affiché devant le message), ou un
        # file_id brut collé à la main (compatibilité ascendante).
        reference = args[0] if args else None
        if reference is not None:
            resolved = files._resolve_file_id_from_room_seq(reference)
            if resolved is not None:
                reference = resolved
        files.handle_download(reference)
        return False

    if cmd == "/react":
        chat.handle_react(args)
        return False

    if cmd == "/reply":
        chat.handle_reply(args)
        return False

    if cmd == "/notify":
        if args not in (["on"], ["off"]):
            ui.show_system_message("Utilisation : /notify on|off")
        else:
            state.notify_enabled = args == ["on"]
            ui.show_system_message("Notifications " + ("activées." if state.notify_enabled else "coupées."))
        return False

    if cmd == "/search":
        chat.handle_search(args)
        return False

    if cmd == "/verify":
        chat.handle_verify(args)
        return False

    if cmd == "/nick":
        chat.handle_nick(args)
        return False

    if cmd == "/admin":
        admin.handle_admin(args)
        return False

    if cmd.startswith("/"):
        ui.show_system_message(f"Commande inconnue : {cmd}. Utilisez /help.")
        return False

    return False
