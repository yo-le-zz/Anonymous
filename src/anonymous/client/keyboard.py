"""Saisie clavier et indicateur de frappe."""

from __future__ import annotations

import curses
import time

import requests

from anonymous.client import state, ui
from anonymous.client.commands import chat, dispatch


def _remember_input(text: str) -> None:
    """Ajoute `text` à l'historique local, sauf doublon consécutif
    immédiat (spam du même message/commande), et plafonne la taille."""

    # Les commandes pouvant contenir un mot de passe ne sont pas mémorisées.
    if not text or text.split()[0].lower() in ("/connect", "/join", "/room", "/admin"):
        return
    if state.input_history and state.input_history[-1] == text:
        return
    state.input_history.append(text)
    if len(state.input_history) > state.MAX_INPUT_HISTORY:
        state.input_history = state.input_history[-state.MAX_INPUT_HISTORY:]


def _maybe_send_typing(input_text: str) -> None:
    """Appelée à chaque caractère tapé. N'envoie un signal "en train
    d'écrire" que pour un VRAI message (jamais pour une commande "/"),
    et seulement toutes les ~3 secondes tant que la saisie continue —
    pas à chaque touche, pour ne pas surcharger le salon."""


    composing_message = bool(input_text) and not input_text.startswith("/")
    now = time.monotonic()

    if composing_message:
        if not state._own_typing_active or (now - state._own_last_typing_sent) > 3:
            state._own_typing_active = True
            state._own_last_typing_sent = now
            state._typing_stop_signal.clear()
            state._typing_signal.set()
    else:
        _send_stopped_typing()


def _send_stopped_typing() -> None:

    if state._own_typing_active:
        state._own_typing_active = False
        state._typing_signal.clear()
        state._typing_stop_signal.set()


# ============================================================
# BOUCLE DE SAISIE
# ============================================================

def input_loop(window):

    input_text = ""
    window.keypad(True)
    window.nodelay(False)

    while state.running:
        ui.draw_chat(window, input_text)

        try:
            key = window.get_wch()
        except curses.error:
            continue

        # `get_wch()` retourne soit un entier (touches spéciales,
        # flèches, Backspace...), soit une chaîne d'UN caractère
        # Unicode (lettres, accents, emoji...) — contrairement à
        # `getch()` qui ne gère que l'ASCII 0-255 et cassait toute
        # saisie contenant des accents ou des emoji.
        #
        # IMPORTANT : Entrée peut être livrée SOIT comme entier
        # (curses.KEY_ENTER) SOIT comme la chaîne "\n"/"\r" selon le
        # terminal — il faut donc la détecter AVANT de trier sur le
        # type, sans quoi "\n" tombe dans la branche "texte", n'est
        # pas imprimable, et Entrée ne fait plus rien du tout (bug
        # réel observé : plus aucun message ni commande ne partait).
        # 27 (ESC) est inclus car certains terminaux / claviers (pavé
        # numérique sur certains émulateurs) livrent Entrée comme ESC
        # dans de rares configurations — fix remonté par l'utilisateur
        # lui-même après un cas réel observé.
        is_enter = key in (curses.KEY_ENTER, 10, 13, 27, "\n", "\r")
        is_backspace = key in (curses.KEY_BACKSPACE, 127, 8, "\x7f", "\b")

        if key in (curses.KEY_PPAGE, curses.KEY_NPAGE, curses.KEY_END):
            if key == curses.KEY_END:
                state.scroll = 0
            else:  # la borne haute est appliquée à l'affichage
                step = state.page_size if key == curses.KEY_PPAGE else -state.page_size
                state.scroll = max(0, state.scroll + step)

        elif is_enter:
            state.scroll = 0
            text = input_text.strip()
            input_text = ""
            state._history_index = None
            state._history_draft = ""
            ui._set_current_input_text(input_text)
            _send_stopped_typing()

            if not text:
                continue

            _remember_input(text)

            if text.startswith("/"):
                if dispatch.handle_command(text):
                    state.running = False
                    break
            else:
                try:
                    chat.send_text_message(text)
                except requests.HTTPError as error:
                    detail = error.response.text if error.response is not None else str(error)
                    ui.show_system_message(f"Erreur serveur : {detail}")
                except Exception as error:
                    ui.show_system_message(f"Erreur : {error}")

        elif is_backspace:
            input_text = input_text[:-1]
            state._history_index = None  # on édite -> on quitte la navigation
            ui._set_current_input_text(input_text)
            if not input_text:
                _send_stopped_typing()

        elif key in (curses.KEY_UP, curses.KEY_DOWN):
            # Rappel local des saisies précédentes (commandes ET
            # messages), comme un shell — jamais envoyé au serveur, ne
            # fonctionne que pour cette connexion (voir input_history).
            if not state.input_history:
                continue

            if key == curses.KEY_UP:
                if state._history_index is None:
                    # Première pression : on mémorise ce qui était en
                    # cours de frappe pour pouvoir y revenir en
                    # redescendant au-delà du message le plus récent.
                    state._history_draft = input_text
                    state._history_index = len(state.input_history) - 1
                elif state._history_index > 0:
                    state._history_index -= 1
                input_text = state.input_history[state._history_index]
            else:  # KEY_DOWN
                if state._history_index is None:
                    continue
                if state._history_index < len(state.input_history) - 1:
                    state._history_index += 1
                    input_text = state.input_history[state._history_index]
                else:
                    # Au-delà du plus récent : retour au brouillon.
                    state._history_index = None
                    input_text = state._history_draft

            ui._set_current_input_text(input_text)

        elif key in (9, "\t"):
            # Tab : complète avec la PREMIÈRE commande proposée (celle
            # affichée en tête de la liste de suggestions au-dessus de
            # la ligne de saisie — voir _matching_commands/draw_chat).
            # Seulement tant que le nom de la commande est en cours de
            # frappe (pas d'espace encore) : une fois les arguments
            # commencés, il n'y a rien à compléter.
            if " " not in input_text:
                suggestions = ui._matching_commands(input_text)
                if suggestions:
                    input_text = suggestions[0][0] + " "
                    state._history_index = None
                    ui._set_current_input_text(input_text)
                    _maybe_send_typing(input_text)

        elif isinstance(key, str) and key.isprintable():
            input_text += key
            state._history_index = None  # on édite -> on quitte la navigation
            ui._set_current_input_text(input_text)
            _maybe_send_typing(input_text)
