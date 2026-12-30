"""Point d’entrée du client."""

from __future__ import annotations

import argparse
import curses
import getpass
import locale
import sys
import traceback

from anonymous import __version__, _core
from anonymous.client import keyboard, state, ui
from anonymous.client.storage import ClientStore


def run_chat(window):

    state.screen = window
    state.running = True

    curses.curs_set(1)
    ui.init_colors()

    ui.show_system_message("Bienvenue sur Anonymous.")
    ui.show_system_message(
        "Aucun message ne sera lisible par le serveur : chiffrement de bout en bout."
    )
    ui.show_system_message(
        "Chaque connexion vous attribue un numéro temporaire (Anonymous #XXXXXX), "
        "jamais un compte : il change à chaque /connect."
    )
    ui.show_system_message("/connect URL puis /join <salon> <mot_de_passe> (ou /room exchange) pour commencer.")
    ui.show_system_message("/help pour la liste des commandes.")

    try:
        keyboard.input_loop(window)
    finally:
        state.running = False


def _new_passphrase() -> str:
    first = getpass.getpass("Nouvelle phrase secrète (12 caractères au moins) : ")
    if len(first) < 12:
        sys.exit("Trop courte : rien n'a changé.")
    if getpass.getpass("Confirmation : ") != first:
        sys.exit("Les saisies diffèrent : rien n'a changé.")
    return first


def _unlock(store: ClientStore) -> None:
    if not store.is_encrypted():
        return
    for _ in range(3):
        if store.unlock(getpass.getpass("Phrase secrète : ")):
            return
        print("Phrase secrète incorrecte.")
    sys.exit("Abandon.")


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(prog="anonymous", description="Client de chat chiffré.")
    parser.add_argument("--version", action="version", version=__version__)
    vault = parser.add_mutually_exclusive_group()
    vault.add_argument("--set-passphrase", action="store_true", help="chiffrer les clés de salon sur ce disque")
    vault.add_argument("--remove-passphrase", action="store_true", help="retirer ce chiffrement")
    args = parser.parse_args(argv)

    _core.harden_process()
    _unlock(state.store)
    if args.set_passphrase or args.remove_passphrase:
        state.store.set_passphrase(_new_passphrase() if args.set_passphrase else None)
        print("Clés de salon " + ("chiffrées." if args.set_passphrase else "non chiffrées."))
        return

    # Indispensable pour que curses gère correctement les caractères
    # Unicode (accents, emoji...) en entrée ET en affichage — sans
    # ceci, Python/curses reste bloqué en locale "C" (ASCII strict) et
    # toute touche accentuée ou tout emoji est silencieusement perdu.
    # Sur certains systèmes (conteneurs minimalistes, Windows sans
    # locale UTF-8 installée...) la locale par défaut de l'utilisateur
    # ("") n'existe pas et lève locale.Error. On retente alors avec
    # "C.UTF-8" (toujours UTF-8, toujours disponible sur les systèmes
    # récents) puis, en dernier recours, on continue sans bloquer :
    # l'affichage restera correct dans la plupart des cas, seule la
    # saisie de caractères très exotiques pourrait être affectée.
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        try:
            locale.setlocale(locale.LC_ALL, "C.UTF-8")
        except locale.Error:
            pass

    try:
        curses.wrapper(run_chat)
    except KeyboardInterrupt:
        pass
    except Exception:
        traceback.print_exc()
