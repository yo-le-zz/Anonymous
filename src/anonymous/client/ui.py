"""Affichage curses."""

from __future__ import annotations

import curses
import time

from anonymous.client import incoming, state, view
from anonymous.client.text import clean


def _current_input_text() -> str:
    with state._current_input_buffer_lock:
        return state._current_input_buffer


def _set_current_input_text(text: str) -> None:
    with state._current_input_buffer_lock:
        state._current_input_buffer = text


def _prune_stale_typing() -> bool:
    """Purge les indicateurs "en train d'écrire" trop anciens (au cas
    où un signal d'arrêt aurait été perdu, ex. déconnexion brutale).
    Retourne True si l'affichage doit être rafraîchi."""

    now = time.monotonic()
    removed = False

    with state.typing_lock:
        stale = [number for number, seen_at in state.typing_users.items() if now - seen_at > state.TYPING_EXPIRY_SECONDS]
        for number in stale:
            del state.typing_users[number]
            removed = True

    return removed


def add_local_message(entry: dict) -> None:
    if entry.get("is_reaction") and not entry.get("unavailable"):
        # Une réaction n'occupe jamais sa propre ligne de discussion :
        # elle est agrégée sur le message ciblé (voir draw_chat). On
        # déduplique par id d'enveloppe (écho local + diffusion WS
        # peuvent toutes les deux livrer la même réaction).
        message_id = entry.get("id")
        with state._seen_reaction_ids_lock:
            if message_id is not None:
                if message_id in state._seen_reaction_ids:
                    return
                state._seen_reaction_ids.add(message_id)

        # `reaction_target_id` est le numéro que l'émetteur a tapé
        # (/react <emoji> <N>) ou celui par défaut (_last_room_seq()) :
        # c'est donc déjà un numéro de salon (`room_seq`), pas un id
        # global — `reactions_by_target` est keyé pareil, voir draw_chat.
        target_room_seq = entry.get("reaction_target_id")
        emoji = entry.get("reaction_emoji")

        if target_room_seq is not None and emoji:
            with state.reactions_lock:
                counts = state.reactions_by_target.setdefault(target_room_seq, {})
                counts[emoji] = counts.get(emoji, 0) + 1
        return

    with state.messages_lock:
        for existing in state.messages:
            if existing.get("id") == entry.get("id") and entry.get("id") is not None:
                return
        state.messages.append(entry)
        del state.messages[:-MAX_MESSAGES]  # mémoire bornée


def _last_room_seq() -> int | None:
    """Numéro de salon (`#N`, propre au salon courant — PAS un id
    global) du dernier vrai message reçu (ni système, ni réaction —
    celles-ci n'apparaissent plus comme des lignes à part entière).
    Utilisé pour que /react et /reply fonctionnent SANS que
    l'utilisateur ait à chercher/compter un numéro à la main."""

    with state.messages_lock:
        for entry in reversed(state.messages):
            if entry.get("room_seq") is not None and not entry.get("system"):
                return entry["room_seq"]
    return None


MAX_MESSAGES = 2000


def show_system_message(text: str) -> None:
    with state.messages_lock:
        state.messages.append({"id": None, "content": text, "system": True})


# ============================================================
# CURSES — COULEURS, AFFICHAGE
# ============================================================

def init_colors():
    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_CYAN, -1)
    curses.init_pair(2, curses.COLOR_GREEN, -1)
    curses.init_pair(3, curses.COLOR_RED, -1)
    curses.init_pair(4, curses.COLOR_YELLOW, -1)
    curses.init_pair(5, curses.COLOR_MAGENTA, -1)
    curses.init_pair(6, curses.COLOR_WHITE, -1)


def safe_addstr(window, y, x, text, attributes=0):
    height, width = window.getmaxyx()

    if y < 0 or y >= height or x < 0 or x >= width:
        return

    text = clean(text)  # point de passage unique de tout texte affiché
    available = width - x - 1

    if available <= 0:
        return

    text = text[:available]

    try:
        window.addstr(y, x, text, attributes)
    except curses.error:
        pass


def _prompt_line(prompt_text: str, default: str = "") -> str:
    """Bloque brièvement pour demander une valeur à l'utilisateur sur
    la ligne de saisie (ex. chemin de destination d'un téléchargement).
    Gère correctement les caractères Unicode (accents...) via
    `get_wch()`. Entrée vide -> retourne `default`. Doit être appelé
    depuis le thread principal (curses), jamais depuis un thread
    d'arrière-plan."""

    if state.screen is None:
        return default

    height, width = state.screen.getmaxyx()
    full_prompt = f"{prompt_text} [{default}] : " if default else f"{prompt_text} : "
    text = ""

    curses.curs_set(1)
    state.prompting = True
    try:
        while True:
            safe_addstr(state.screen, height - 1, 0, " " * (width - 1))
            safe_addstr(state.screen, height - 1, 0, full_prompt, curses.color_pair(2) | curses.A_BOLD)
            safe_addstr(state.screen, height - 1, min(width - 2, len(full_prompt)), text, curses.color_pair(6))
            state.screen.refresh()

            try:
                key = state.screen.get_wch()
            except curses.error:
                continue

            # Même bug que celui corrigé dans input_loop (voir plus
            # bas) : `get_wch()` peut livrer Entrée/Backspace comme un
            # entier SPÉCIAL (curses.KEY_ENTER...) OU comme la CHAÎNE
            # "\n"/"\r"/"\x7f" selon le terminal. Ce prompt ne testait
            # Entrée que dans le cas entier — sur un terminal livrant
            # la chaîne, taper un chemin et appuyer sur Entrée ne
            # faisait RIEN (bug réel observé : impossible de valider
            # un chemin de destination personnalisé). Détecté
            # indépendamment du type, comme dans input_loop.
            is_enter = key in (curses.KEY_ENTER, 10, 13, "\n", "\r")
            is_backspace = key in (curses.KEY_BACKSPACE, 127, 8, "\x7f", "\b")

            if is_enter:
                return text.strip() or default
            if is_backspace:
                text = text[:-1]
            elif key == 27:  # Échap : annule, garde le défaut
                return default
            elif isinstance(key, str) and key.isprintable():
                text += key
    finally:
        state.prompting = False
        curses.curs_set(0)


def _typing_status_text() -> str:
    _prune_stale_typing()

    with state.state_lock:
        my_number = state.own_anonymous_number

    with state.typing_lock:
        numbers = [n for n in state.typing_users if n != my_number]

    if not numbers:
        return ""

    if len(numbers) > 2:
        return "Plusieurs personnes sont en train d'écrire..."

    names = [incoming._format_display_name(n, my_number) for n in numbers]

    if len(names) == 1:
        return f"{names[0]} est en train d'écrire..."

    return f"{names[0]} et {names[1]} sont en train d'écrire..."


def _matching_commands(input_text: str) -> list[tuple[str, str, str]]:
    if not input_text.startswith("/"):
        return []

    parts = input_text.split(" ", 1)
    typed_command = parts[0].lower()
    has_args_started = len(parts) > 1

    if has_args_started:
        # La commande est déjà choisie : un seul rappel de son gabarit
        # d'arguments, pas une liste de correspondances.
        match = next((c for c in state.COMMAND_HELP if c[0] == typed_command), None)
        return [match] if match else []

    return [c for c in state.COMMAND_HELP if c[0].startswith(typed_command)][:5]


def _message_lines(messages: list[dict], width: int) -> list[list[tuple[int, str, int]]]:
    """Lignes d'écran : chaque ligne est une liste de `(colonne, texte, style)`."""
    # Regroupe les lignes indisponibles identiques en « (×N) ».
    collapsed: list[tuple[dict, int]] = []
    for message in messages:
        previous = collapsed[-1][0] if collapsed else None
        if (
            previous is not None
            and message.get("unavailable")
            and previous.get("unavailable")
            and previous.get("content") == message.get("content")
        ):
            collapsed[-1] = (previous, collapsed[-1][1] + 1)
        else:
            collapsed.append((message, 1))

    usable = max(4, width - 3)
    lines: list[list[tuple[int, str, int]]] = []
    for message, repeats in collapsed:
        content = str(message.get("content", ""))
        if repeats > 1:
            content = f"{content}  (×{repeats})"

        if message.get("system") or message.get("unavailable"):
            attributes = (
                curses.color_pair(4) if message.get("system") else curses.color_pair(3) | curses.A_DIM
            )
            lines.extend([(2, part, attributes)] for part in view.wrap(clean(content), usable))
            continue

        room_seq = message.get("room_seq")
        id_prefix = f"#{room_seq} " if room_seq is not None else ""
        number = message.get("anonymous_number")
        nickname = state.local_nicknames.get(number) if number is not None else None
        pair = state.NICKNAME_COLOR_PAIRS.get(nickname[1], 1) if nickname else 1
        prefix = clean(f"{message.get('display_name', 'Anonymous #??????')} : ")

        if room_seq is not None:
            with state.reactions_lock:
                reactions = dict(state.reactions_by_target.get(room_seq) or {})
            if reactions:
                content += "  " + " ".join(f"{emoji}×{count}" for emoji, count in reactions.items())

        used = len(id_prefix) + sum(view.char_width(c) for c in prefix)
        first, *rest = view.wrap(clean(content), usable - used, usable - 2)
        lines.append(
            [
                (2, id_prefix, curses.A_DIM),
                (2 + len(id_prefix), prefix, curses.color_pair(pair) | curses.A_BOLD),
                (2 + used, first, curses.color_pair(6)),
            ]
        )
        lines.extend([(4, part, curses.color_pair(6))] for part in rest)
    return lines


def refresh() -> None:
    """Redessine depuis un fil d'arrière-plan, sans écraser une question en cours."""
    if state.screen is not None and not state.prompting:
        draw_chat(state.screen, _current_input_text())


def set_progress(label: str, done: int, total: int) -> None:
    previous = state.progress.get(label)
    state.progress[label] = (done, total)
    # Au plus un rafraîchissement par point de pourcentage.
    if previous is None or int(previous[0] * 100 / max(1, total)) != int(done * 100 / max(1, total)):
        refresh()


def clear_progress(label: str) -> None:
    state.progress.pop(label, None)
    refresh()


def draw_chat(window, input_text=""):
    with state.draw_lock:
        height, width = window.getmaxyx()
        window.erase()

        title = " ANONYMOUS "
        title_x = max(0, (width - len(title)) // 2)
        safe_addstr(window, 0, title_x, title, curses.color_pair(1) | curses.A_BOLD)

        with state.state_lock:
            status = (
                f"{state.server_url or '(déconnecté)'}  •  salon: {state.current_room_name or '(aucun)'}"
                f"  •  {('Anonymous #%06d' % state.own_anonymous_number) if state.own_anonymous_number else '(pas de session)'}"
            )

        safe_addstr(window, 1, 2, status, curses.color_pair(5))

        # Zone réservée en bas, AU-DESSUS de la ligne de saisie, pour :
        # - les suggestions de commande (jusqu'à 5 lignes, seulement
        #   pendant la frappe d'une commande) ;
        # - l'indicateur "en train d'écrire" (1 ligne, façon Discord).
        # Dimensionnée dynamiquement pour ne pas gâcher de place quand
        # rien n'est affiché.
        suggestions = _matching_commands(input_text)
        typing_text = _typing_status_text()

        status_lines = [view.progress_bar(label, *values) for label, values in list(state.progress.items())]
        if state.scroll:
            status_lines.append(f"↑ historique ({state.scroll} lignes plus bas) — Fin pour revenir")

        reserved_bottom = 2 + len(status_lines)  # séparateur + ligne de saisie + états
        if typing_text:
            reserved_bottom += 1
        if suggestions:
            reserved_bottom += len(suggestions)

        with state.messages_lock:
            now = time.time()
            current_messages = [m for m in state.messages if not m.get("expires_at") or m["expires_at"] > now]

        message_height = max(1, height - 2 - reserved_bottom)
        lines = _message_lines(current_messages, width)

        # En remontant dans l'historique, la vue reste en place à l'arrivée
        # de nouveaux messages.
        if state.scroll and len(lines) > state.line_count:
            state.scroll += len(lines) - state.line_count
        state.line_count = len(lines)
        state.page_size = max(1, message_height - 1)
        start, end, state.scroll = view.window_bounds(len(lines), message_height, state.scroll)

        for y, segments in enumerate(lines[start:end], start=2):
            for x, text, attributes in segments:
                safe_addstr(window, y, x, text, attributes)

        bottom_y = height - reserved_bottom

        for offset, (name, placeholder, description) in enumerate(suggestions):
            line = f"{name} {placeholder}" if placeholder else name
            safe_addstr(window, bottom_y + offset, 2, f"{line}  — {description}", curses.color_pair(2) | curses.A_DIM)

        if typing_text:
            safe_addstr(
                window, bottom_y + len(suggestions), 2, typing_text,
                curses.color_pair(5) | curses.A_ITALIC if hasattr(curses, "A_ITALIC") else curses.color_pair(5),
            )

        for offset, line in enumerate(status_lines, start=len(status_lines)):
            safe_addstr(window, height - 2 - 2 * len(status_lines) + offset, 2, line, curses.color_pair(1))

        safe_addstr(window, height - 2, 0, "-" * max(1, width - 1), curses.color_pair(1))
        safe_addstr(window, height - 1, 0, "> ", curses.color_pair(2) | curses.A_BOLD)
        shown = input_text[-max(1, width - 4) :]  # la fin d'une saisie longue reste visible
        safe_addstr(window, height - 1, 2, shown, curses.color_pair(6))

        cursor_x = min(width - 1, 2 + len(shown))
        try:
            window.move(height - 1, cursor_x)
        except curses.error:
            pass

        window.refresh()
