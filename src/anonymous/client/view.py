"""Calculs d'affichage sans curses : retour à la ligne, défilement, recherche."""

from __future__ import annotations

import unicodedata


def char_width(char: str) -> int:
    if unicodedata.combining(char) or char == "\u200d":
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def wrap(text: str, first: int, following: int | None = None) -> list[str]:
    """Découpe en colonnes, à un espace quand c'est possible.

    `first` est la largeur de la première ligne, `following` celle des suivantes.
    """
    limit = max(2, first)
    following = max(2, following or first)
    lines: list[str] = []
    start = used = 0
    space = None
    index = 0
    while index < len(text):
        width = char_width(text[index])
        if used + width > limit:
            cut = space + 1 if space is not None and space >= start else index
            lines.append(text[start:cut].rstrip(" "))
            start = index = cut
            used, space, limit = 0, None, following
            continue
        if text[index] == " ":
            space = index
        used += width
        index += 1
    lines.append(text[start:])
    return lines


def window_bounds(total: int, height: int, offset: int) -> tuple[int, int, int]:
    """`(début, fin, décalage corrigé)` ; `offset` compte les lignes depuis le bas."""
    offset = max(0, min(offset, total - height))
    end = total - offset
    return max(0, end - height), end, offset


def progress_bar(label: str, done: int, total: int, cells: int = 20) -> str:
    ratio = min(1.0, done / total) if total > 0 else 0.0
    filled = int(ratio * cells)
    return f"{int(ratio * 100):>3} % [{'#' * filled}{'-' * (cells - filled)}] {label}"


def fold(text: str) -> str:
    """Comparaison sans casse ni accents."""
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def search(messages: list[dict], query: str, limit: int = 20) -> list[str]:
    """Les derniers messages déchiffrés contenant `query`, en mémoire uniquement."""
    needle = fold(query)
    found = []
    for entry in messages:
        if entry.get("system") or entry.get("unavailable"):
            continue
        content = str(entry.get("content", ""))
        position = fold(content).find(needle)
        if position < 0:
            continue
        start = max(0, position - 30)
        excerpt = ("…" if start else "") + content[start : start + 100]
        found.append(f"#{entry.get('room_seq')} {entry.get('display_name', 'Anonymous')} : {excerpt}")
    return found[-limit:]
