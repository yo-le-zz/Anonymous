"""Retour à la ligne, défilement, recherche et affichage curses réel."""

import curses

from anonymous.client import state, ui, view


def test_wrap_keeps_every_word_within_width():
    lines = view.wrap("un message assez long pour tenir sur plusieurs lignes", 12)
    assert all(len(line) <= 12 for line in lines)
    assert " ".join(lines).split() == "un message assez long pour tenir sur plusieurs lignes".split()


def test_wrap_counts_wide_characters_and_cuts_long_words():
    assert view.wrap("日本語テキスト", 6) == ["日本語", "テキス", "ト"]
    assert view.wrap("a" * 10, 4) == ["aaaa", "aaaa", "aa"]
    assert view.wrap("", 10) == [""]


def test_window_bounds_is_clamped():
    assert view.window_bounds(100, 10, 0) == (90, 100, 0)
    assert view.window_bounds(100, 10, 500) == (0, 10, 90)
    assert view.window_bounds(3, 10, 5) == (0, 3, 0)


def test_search_ignores_case_accents_and_system_lines():
    messages = [{"content": "Réunion à midi", "room_seq": 1}, {"content": "reunion", "system": True}]
    assert view.search(messages, "REUNION") == ["#1 Anonymous : Réunion à midi"]


def test_progress_bar():
    assert view.progress_bar("Envoi", 5, 10, cells=4) == " 50 % [##--] Envoi"


class _Window:
    def __init__(self):
        self.rows = {}

    def getmaxyx(self):
        return 12, 30

    def addstr(self, y, x, text, attributes=0):
        row = self.rows.get(y, "").ljust(x)
        self.rows[y] = row[:x] + text + row[x + len(text) :]

    def erase(self):
        self.rows = {}

    def move(self, y, x):
        pass

    def refresh(self):
        pass


def test_long_history_scrolls_and_shows_progress(monkeypatch):
    monkeypatch.setattr(curses, "color_pair", lambda number: 0)
    monkeypatch.setattr(state, "messages", [{"content": f"ligne {i}", "system": True} for i in range(40)])
    monkeypatch.setattr(state, "scroll", 0)
    monkeypatch.setattr(state, "progress", {"Envoi": (1, 2)})
    window = _Window()

    ui.draw_chat(window)
    screen = "\n".join(window.rows.values())
    assert "ligne 39" in screen and "ligne 0\n" not in screen and "50 %" in screen

    state.scroll = 999
    ui.draw_chat(window)
    screen = "\n".join(window.rows.values())
    assert "ligne 0" in screen and "ligne 39" not in screen and "historique" in screen
    assert max(window.rows) == 11 and window.rows[11].startswith("> ")
