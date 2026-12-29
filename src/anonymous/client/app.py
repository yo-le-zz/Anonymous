"""Point d’entrée du client."""

from __future__ import annotations

import curses
import locale
import traceback

from anonymous import _core
from anonymous.client import keyboard, state, ui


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


def main():
    _core.harden_process()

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
