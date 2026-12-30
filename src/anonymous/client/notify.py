"""Notifications : bip et bulle de bureau, sans aucun contenu.

Le texte est fixe : ni message, ni auteur, ni nom de salon n'atteignent le
système de notifications (et donc son historique).
"""

from __future__ import annotations

import curses
import shutil
import subprocess
import sys
import threading
import time

TITLE, BODY = "Anonymous", "Nouveau message"
MIN_INTERVAL_SECONDS = 5.0
_last = float("-inf")


def desktop_command() -> list[str] | None:
    """Arguments fixes, jamais de shell."""
    if sys.platform == "darwin" and shutil.which("osascript"):
        return ["osascript", "-e", f'display notification "{BODY}" with title "{TITLE}"']
    if sys.platform.startswith("linux") and shutil.which("notify-send"):
        return ["notify-send", TITLE, BODY]
    return None


def _show(command: list[str]) -> None:
    try:
        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass


def new_message() -> bool:
    """Signale un message ; au plus une fois toutes les cinq secondes."""
    global _last
    now = time.monotonic()
    if now - _last < MIN_INTERVAL_SECONDS:
        return False
    _last = now
    try:
        curses.beep()
    except curses.error:
        pass
    command = desktop_command()
    if command:
        threading.Thread(target=_show, args=(command,), daemon=True).start()
    return True
