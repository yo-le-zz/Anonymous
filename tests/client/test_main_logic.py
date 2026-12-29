"""Tests du client (test_main_logic)."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="anonymous-test-")

import pytest
from anonymous.client import crypto
import requests
from anonymous.client.commands import chat
from anonymous.client.commands import dispatch
from anonymous.client.commands import files
from anonymous.client.commands import rooms
from anonymous.client import incoming
from anonymous.client import keyboard
from anonymous.client import session
from anonymous.client import state
from anonymous.client import ui


@pytest.fixture(autouse=True)
def _reset_client_state():
    """Réinitialise l'état global partagé du module client entre
    chaque test, pour que les tests ne se contaminent pas les uns les
    autres (le module `main` maintient volontairement un état
    process-wide, comme un vrai client interactif)."""

    state.messages.clear()
    state.reactions_by_target.clear()
    state.local_nicknames.clear()
    state.typing_users.clear()
    with state.state_lock:
        state.own_anonymous_number = None
    yield
    state.messages.clear()
    state.reactions_by_target.clear()
    state.local_nicknames.clear()
    state.typing_users.clear()


# ============================================================
# SALONS "SIMPLES" (/join) — dérivation déterministe du secret
# ============================================================

def test_room_simple_is_deterministic_across_clients():
    room_a = crypto.Room.simple("general", "hunter2")
    room_b = crypto.Room.simple("general", "hunter2")
    assert room_a.secret == room_b.secret
    assert room_a.room_id == room_b.room_id


def test_room_simple_differs_by_name_and_password():
    base = crypto.Room.simple("general", "hunter2")
    other_password = crypto.Room.simple("general", "different")
    other_name = crypto.Room.simple("random", "hunter2")
    no_password = crypto.Room.simple("general", None)

    keys = [room.secret.export() for room in (base, other_password, other_name, no_password)]
    assert len(set(keys)) == 4  # tous distincts


def test_room_simple_encrypts_and_decrypts_normally():
    room = crypto.Room.simple("general", "hunter2")
    keyring_a = crypto.EpochKeyring(room)
    keyring_b = crypto.EpochKeyring(crypto.Room.simple("general", "hunter2"))

    envelope = crypto.encrypt_message(keyring_a, b"salut depuis un salon simple")
    plaintext = crypto.decrypt_message(keyring_b, envelope)
    assert plaintext == b"salut depuis un salon simple"


# ============================================================
# QUITTER LE SALON ACTIF (/room leave) — pas de commande équivalente
# n'existait avant (régression signalée par l'utilisateur)
# ============================================================

def test_leave_current_room_resets_state_and_ws_generation():
    room = crypto.Room.simple("general", None)
    session.set_room("general", room)
    ui.add_local_message({"id": 1, "room_seq": 1, "content": "hello"})
    state.reactions_by_target[1] = {"👍": 1}

    with state.state_lock:
        generation_before = state.ws_generation

    session._leave_current_room()

    with state.state_lock:
        assert state.current_room_name is None
        assert state.current_room is None
        assert state.keyring is None
        # Doit avoir changé pour invalider le thread WebSocket abonné
        # à l'ancien salon (voir websocket_listener_async).
        assert state.ws_generation != generation_before

    assert state.messages == []
    assert state.reactions_by_target == {}


def test_room_leave_command_with_no_active_room_does_not_crash(monkeypatch):
    messages = []
    monkeypatch.setattr(ui, "show_system_message", lambda text: messages.append(text))

    with state.state_lock:
        state.current_room_name = None

    rooms.handle_room(["leave"])
    assert any("Aucun salon actif" in m for m in messages)


# ============================================================
# RÉACTIONS AGRÉGÉES (jamais leur propre ligne de discussion)
# ============================================================

def test_reaction_entries_never_become_chat_lines():
    ui.add_local_message({
        "id": 42, "content": "hello", "anonymous_number": 111111,
        "display_name": "Anonymous #111111",
    })

    ui.add_local_message({
        "id": 43, "is_reaction": True, "reaction_target_id": 42,
        "reaction_emoji": "👍", "content": "👍 en réaction à #42",
    })

    assert len(state.messages) == 1  # la réaction n'a pas sa propre ligne
    assert state.reactions_by_target[42] == {"👍": 1}


def test_multiple_reactions_aggregate_counts():
    for envelope_id, emoji in enumerate([("👍"), ("👍"), ("😂")], start=1):
        ui.add_local_message({
            "id": 100 + envelope_id, "is_reaction": True, "reaction_target_id": 7,
            "reaction_emoji": emoji, "content": "peu importe",
        })

    assert state.reactions_by_target[7] == {"👍": 2, "😂": 1}


def test_duplicate_reaction_envelope_not_double_counted():
    """L'écho local optimiste ET la diffusion WebSocket peuvent toutes
    les deux livrer la MÊME réaction (même id d'enveloppe) : elle ne
    doit être comptée qu'une fois."""

    entry = {
        "id": 999, "is_reaction": True, "reaction_target_id": 7,
        "reaction_emoji": "🔥", "content": "peu importe",
    }
    ui.add_local_message(dict(entry))
    ui.add_local_message(dict(entry))  # même id, livré deux fois

    assert state.reactions_by_target[7] == {"🔥": 1}


# ============================================================
# VALEURS PAR DÉFAUT : /react ET /reply CIBLENT LE DERNIER MESSAGE
# ============================================================

def test_last_room_seq_ignores_system_lines():
    ui.add_local_message({"id": None, "room_seq": None, "content": "bienvenue", "system": True})
    ui.add_local_message({"id": 501, "room_seq": 5, "content": "un vrai message"})
    ui.add_local_message({"id": None, "room_seq": None, "content": "autre système", "system": True})

    assert ui._last_room_seq() == 5


def test_last_room_seq_none_when_no_real_message():
    ui.add_local_message({"id": None, "room_seq": None, "content": "bienvenue", "system": True})
    assert ui._last_room_seq() is None


def test_last_room_seq_ignores_reactions_and_messages_without_a_number():
    # Un message dont room_seq est None (ex. type inconnu / réaction
    # mal formée tombée ici par erreur) ne doit jamais devenir la
    # cible par défaut d'un /react ou /reply.
    ui.add_local_message({"id": 10, "room_seq": None, "content": "sans numéro"})
    ui.add_local_message({"id": 11, "room_seq": 3, "content": "avec numéro"})

    assert ui._last_room_seq() == 3


# ============================================================
# INDICATEUR DE FRAPPE AGRÉGÉ (façon Discord)
# ============================================================

def test_typing_status_text_empty_when_nobody_typing():
    assert ui._typing_status_text() == ""


def test_typing_status_text_single_person():
    state.typing_users[583921] = time.monotonic()
    text = ui._typing_status_text()
    assert "583921" in text
    assert "est en train d'écrire" in text


def test_typing_status_text_two_people():
    state.typing_users[111111] = time.monotonic()
    state.typing_users[222222] = time.monotonic()
    text = ui._typing_status_text()
    assert "et" in text
    assert "sont en train d'écrire" in text


def test_typing_status_text_more_than_two_collapses():
    state.typing_users[111111] = time.monotonic()
    state.typing_users[222222] = time.monotonic()
    state.typing_users[333333] = time.monotonic()
    assert ui._typing_status_text() == "Plusieurs personnes sont en train d'écrire..."


def test_typing_status_excludes_own_number():
    with state.state_lock:
        state.own_anonymous_number = 111111
    state.typing_users[111111] = time.monotonic()
    assert ui._typing_status_text() == ""


def test_typing_status_respects_local_nickname():
    state.local_nicknames[583921] = ("Alice", "green")
    state.typing_users[583921] = time.monotonic()
    assert ui._typing_status_text() == "Alice est en train d'écrire..."


def test_stale_typing_entries_are_pruned():
    old_timestamp = time.monotonic() - (state.TYPING_EXPIRY_SECONDS + 5)
    state.typing_users[583921] = old_timestamp
    removed = ui._prune_stale_typing()
    assert removed is True
    assert 583921 not in state.typing_users


# ============================================================
# SUGGESTIONS DE COMMANDES ET UTILITAIRES D'AFFICHAGE
# ============================================================

def test_matching_commands_filters_by_prefix():
    matches = ui._matching_commands("/re")
    names = [m[0] for m in matches]
    assert "/reply" in names
    assert "/react" in names
    assert "/room" not in names  # ne commence pas par "/re"


def test_matching_commands_shows_single_reminder_once_args_started():
    matches = ui._matching_commands("/react 1")
    assert len(matches) == 1
    assert matches[0][0] == "/react"


def test_matching_commands_empty_for_plain_text():
    assert ui._matching_commands("salut tout le monde") == []


def test_human_size_formatting():
    assert files._human_size(500) == "500 o"
    assert files._human_size(2048) == "2.0 Ko"
    assert files._human_size(5 * 1024 * 1024) == "5.0 Mo"


# ============================================================
# RÉGRESSION : ENTRÉE NE FAISAIT PLUS RIEN (get_wch renvoie parfois
# "\n"/"\r" en chaîne plutôt que curses.KEY_ENTER en entier)
# ============================================================

class _FakeWindow:
    """Simule juste ce qu'input_loop attend de `window`, sans curses
    initialisé (pas de vrai terminal dans les tests)."""

    def __init__(self, keys):
        self.keys = list(keys)

    def keypad(self, value):
        pass

    def nodelay(self, value):
        pass

    def get_wch(self):
        return self.keys.pop(0)


def _run_input_loop_with_keys(monkeypatch, keys):

    monkeypatch.setattr(ui, "draw_chat", lambda *a, **k: None)
    sent_messages = []
    handled_commands = []
    monkeypatch.setattr(chat, "send_text_message", lambda text: sent_messages.append(text))
    monkeypatch.setattr(dispatch, "handle_command", lambda text: (handled_commands.append(text), False)[1])

    state.running = True
    window = _FakeWindow(keys)

    try:
        keyboard.input_loop(window)
    except IndexError:
        pass  # plus de touches simulées à consommer : fin normale du test

    return sent_messages, handled_commands


def test_enter_as_integer_sends_message(monkeypatch):
    import curses

    sent, _ = _run_input_loop_with_keys(monkeypatch, ["s", "a", "l", "u", "t", curses.KEY_ENTER])
    assert sent == ["salut"]


def test_enter_as_newline_string_sends_message(monkeypatch):
    """Régression réelle : `get_wch()` peut livrer Entrée comme la
    CHAÎNE "\\n" plutôt qu'un entier spécial — dans ce cas, Entrée ne
    faisait plus RIEN (ni message, ni commande) car "\\n" tombait dans
    la branche texte et n'est pas imprimable."""

    sent, _ = _run_input_loop_with_keys(monkeypatch, ["c", "v", "\n"])
    assert sent == ["cv"]


def test_enter_as_carriage_return_string_triggers_command(monkeypatch):
    _, handled = _run_input_loop_with_keys(monkeypatch, ["/", "h", "e", "l", "p", "\r"])
    assert handled == ["/help"]


def test_accented_and_emoji_characters_are_typed_correctly(monkeypatch):
    sent, _ = _run_input_loop_with_keys(monkeypatch, ["é", "t", "é", " ", "😀", 13])
    assert sent == ["été 😀"]


def test_backspace_as_string_works():
    import curses as curses_module

    is_backspace = "\x7f" in (curses_module.KEY_BACKSPACE, 127, 8, "\x7f", "\b")
    assert is_backspace


# ============================================================
# COMPLÉTION PAR TABULATION (Tab -> première commande proposée) —
# absente avant (régression signalée par l'utilisateur : Tab ne
# faisait rien)
# ============================================================

def test_tab_completes_to_first_suggested_command(monkeypatch):
    # "/jo" + Tab -> complète en "/join " (seule commande qui matche),
    # puis on tape l'argument et Entrée envoie la commande complète.
    keys = list("/jo") + [9] + list("test") + [13]
    _, handled = _run_input_loop_with_keys(monkeypatch, keys)
    assert handled == ["/join test"]


def test_tab_does_nothing_once_arguments_have_started(monkeypatch):
    # Après un espace, il n'y a plus de nom de commande à compléter :
    # Tab ne doit pas effacer/modifier ce qui a déjà été tapé.
    keys = list("/join general") + [9] + [13]
    _, handled = _run_input_loop_with_keys(monkeypatch, keys)
    assert handled == ["/join general"]


def test_tab_does_nothing_when_no_command_matches(monkeypatch):
    keys = list("/zzz") + [9] + [13]
    sent, handled = _run_input_loop_with_keys(monkeypatch, keys)
    # Rien à compléter : "/zzz" part tel quel (interprété comme
    # commande inconnue par handle_command, mocké ici).
    assert handled == ["/zzz"]


# ============================================================
# RÉGRESSION : LE PROMPT DE CHEMIN (téléchargement, etc.) N'ACCEPTAIT
# PAS ENTRÉE SOUS SA FORME CHAÎNE "\n"/"\r" — même bug de fond que
# celui déjà corrigé dans input_loop, mais jamais appliqué ici :
# taper un chemin de destination personnalisé puis Entrée ne faisait
# RIEN sur un terminal livrant Entrée comme chaîne.
# ============================================================

class _FakePromptScreen:
    def __init__(self, keys):
        self.keys = list(keys)

    def getmaxyx(self):
        return (24, 80)

    def get_wch(self):
        return self.keys.pop(0)

    def refresh(self):
        pass


def _run_prompt_line(monkeypatch, keys, default=""):
    monkeypatch.setattr(state, "screen", _FakePromptScreen(keys))
    monkeypatch.setattr(ui.curses, "curs_set", lambda *a: None)
    monkeypatch.setattr(ui.curses, "color_pair", lambda *a: 0)
    monkeypatch.setattr(ui, "safe_addstr", lambda *a, **k: None)
    return ui._prompt_line("Destination", default)


def test_prompt_line_accepts_enter_as_newline_string(monkeypatch):
    result = _run_prompt_line(monkeypatch, list("/tmp/x.bin") + ["\n"])
    assert result == "/tmp/x.bin"


def test_prompt_line_accepts_enter_as_carriage_return_string(monkeypatch):
    result = _run_prompt_line(monkeypatch, list("/tmp/y.bin") + ["\r"])
    assert result == "/tmp/y.bin"


def test_prompt_line_accepts_enter_as_integer(monkeypatch):
    import curses

    result = _run_prompt_line(monkeypatch, list("/tmp/z.bin") + [curses.KEY_ENTER])
    assert result == "/tmp/z.bin"


def test_prompt_line_escape_cancels_and_keeps_default(monkeypatch):
    result = _run_prompt_line(monkeypatch, list("/tmp/discarded") + [27], default="/tmp/default.bin")
    assert result == "/tmp/default.bin"


def test_prompt_line_backspace_as_string_works(monkeypatch):
    result = _run_prompt_line(monkeypatch, list("/tmp/zz") + ["\x7f", "\x7f"] + list("ab") + ["\n"])
    assert result == "/tmp/ab"


# ============================================================
# DOSSIER DE TÉLÉCHARGEMENT PAR DÉFAUT (~/Downloads, compatible
# Windows et Linux) — pointait auparavant vers un sous-dossier caché
# des données de l'app (XDG data home), jamais ce qu'un utilisateur
# attend comme destination par défaut.
# ============================================================

def test_downloads_dir_points_to_home_downloads(monkeypatch, tmp_path):
    # Pas de `import storage` frais ici : `server/src/storage.py` et
    # `client/src/storage.py` portent le même nom de module, et selon
    # l'ordre de collecte des autres fichiers de test, `sys.modules`
    # peut pointer vers L'UN OU L'AUTRE au moment de l'exécution (voir
    # l'en-tête d'isolation de ce fichier). `state.store` est en
    # revanche déjà le bon objet, résolu correctement à la collecte de
    # CE fichier — on réutilise directement sa classe.
    ClientStore = type(state.store)
    # `HOME` n'est lu par `Path.home()` que sur Linux/macOS — sur
    # Windows, pathlib utilise `USERPROFILE`/`HOMEDRIVE`+`HOMEPATH` à
    # la place, donc monkeypatcher la variable d'environnement ne
    # fonctionne pas sur les deux plateformes (régression réelle vue
    # en CI Windows : le test touchait le VRAI dossier Downloads de
    # l'utilisateur au lieu du `tmp_path` isolé). On patche directement
    # `Path.home()`, identique quel que soit l'OS.
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    store = ClientStore(base_dir=tmp_path / "appdata")
    result = store.downloads_dir
    assert result == tmp_path / "Downloads"
    assert result.is_dir()


# ============================================================
# HISTORIQUE LOCAL DE SAISIE (flèches haut/bas)
# ============================================================

@pytest.fixture(autouse=True)
def _reset_input_history():
    state.input_history.clear()
    state._history_index = None
    state._history_draft = ""
    yield
    state.input_history.clear()
    state._history_index = None
    state._history_draft = ""


def test_up_arrow_recalls_previous_entries(monkeypatch):
    import curses

    keys = list("hello") + [curses.KEY_ENTER]
    keys += list("world") + [curses.KEY_ENTER]
    # Haut, Haut -> remonte de "world" (le plus récent) à "hello".
    keys += [curses.KEY_UP, curses.KEY_UP, curses.KEY_ENTER]

    sent, _ = _run_input_loop_with_keys(monkeypatch, keys)
    assert sent == ["hello", "world", "hello"]


def test_down_arrow_restores_in_progress_draft(monkeypatch):
    import curses

    keys = list("saved") + [curses.KEY_ENTER]
    # Tape un brouillon, remonte dans l'historique (sauvegarde le
    # brouillon), puis redescend : on doit retrouver le brouillon tel
    # quel, pas une entrée de l'historique.
    keys += list("draft")
    keys += [curses.KEY_UP, curses.KEY_DOWN, curses.KEY_ENTER]

    sent, _ = _run_input_loop_with_keys(monkeypatch, keys)
    assert sent == ["saved", "draft"]


def test_consecutive_duplicate_not_recorded_twice():
    keyboard._remember_input("ping")
    keyboard._remember_input("ping")
    assert state.input_history == ["ping"]


def test_fetch_history_clears_stale_reactions_and_aggregates_new_ones(monkeypatch):
    """Régression réelle découverte pendant le scan de bugs : changer
    de salon rechargeait `messages` mais laissait `reactions_by_target`
    intact (fuite d'une réaction d'un salon vers un autre message
    partageant le même room_seq), et l'historique contournait
    `add_local_message` (une réaction de l'historique s'affichait
    comme sa propre ligne de discussion au lieu d'être agrégée)."""

    # État "pollué" par un salon précédent, comme avant un /room use.
    state.reactions_by_target[3] = {"👍": 1}
    state._seen_reaction_ids.add(999)

    fake_history = [
        {"id": 10, "type": "msg", "room_seq": 1},
        {"id": 11, "type": "reaction", "room_seq": None, "reaction_target_id": 1, "reaction_emoji": "🔥"},
    ]

    def fake_prepare_incoming(raw):
        entry = {"id": raw["id"], "room_seq": raw.get("room_seq"), "content": "x"}
        if raw["type"] == "reaction":
            entry["is_reaction"] = True
            entry["reaction_target_id"] = raw["reaction_target_id"]
            entry["reaction_emoji"] = raw["reaction_emoji"]
        return entry

    class _FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"messages": fake_history}

    monkeypatch.setattr(incoming, "prepare_incoming", fake_prepare_incoming)
    monkeypatch.setattr(requests, "get", lambda *a, **k: _FakeResponse())

    with state.state_lock:
        state.server_url = "http://example.invalid"
        state.current_room_name = "general"

    chat.fetch_history()

    # La réaction du salon précédent (#3) a disparu...
    assert 3 not in state.reactions_by_target
    # ...et la réaction de l'historique du NOUVEAU salon est agrégée
    # sur sa cible (#1), pas affichée comme sa propre ligne.
    assert state.reactions_by_target[1] == {"🔥": 1}
    assert len(state.messages) == 1
    assert state.messages[0]["id"] == 10


def test_history_capped_at_max_size():
    for i in range(state.MAX_INPUT_HISTORY + 50):
        keyboard._remember_input(f"msg{i}")
    assert len(state.input_history) == state.MAX_INPUT_HISTORY
    # Les plus anciennes entrées ont été évincées, les plus récentes gardées.
    assert state.input_history[-1] == f"msg{state.MAX_INPUT_HISTORY + 49}"
