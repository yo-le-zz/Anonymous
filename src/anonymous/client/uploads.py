"""Envois reprenables.

Le fichier est chiffré UNE fois dans un fichier tampon ; la reprise renvoie
exactement les mêmes octets. Rechiffrer un fichier modifié avec la même clé
réutiliserait des nonces.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import requests

from anonymous.client import net, session, state
from anonymous.client.config import Config
from anonymous.client.storage import _ensure_dir, _write_secret

PIECE_SIZE = 1024 * 1024
_ATTEMPTS = 5


def directory() -> Path:
    path = state.store.base_dir / "uploads"
    _ensure_dir(path)
    return path


def spool_path() -> Path:
    return directory() / "pending.bin"


def load_pending() -> dict | None:
    try:
        return json.loads((directory() / "pending.json").read_text())
    except (OSError, ValueError):
        return None


def save_pending(job: dict) -> None:
    _write_secret(directory() / "pending.json", json.dumps(job))


def clear_pending() -> None:
    spool_path().unlink(missing_ok=True)
    (directory() / "pending.json").unlink(missing_ok=True)


def _call(method: str, url: str, **kwargs):
    kwargs.setdefault("timeout", 60)
    return requests.request(method, url, proxies=net.proxies(url), **kwargs)


def transfer(job: dict, progress=lambda done, total: None) -> str:
    """Envoie le tampon depuis l'offset connu du serveur ; retourne le file_id."""
    base = job["server"]
    total = spool_path().stat().st_size
    failures = 0

    while True:
        try:
            if not job.get("upload_id"):
                response = _call("POST", f"{base}/uploads", json={"size": total}, headers=session.http_headers())
                response.raise_for_status()
                job["upload_id"] = response.json()["upload_id"]
                save_pending(job)

            url = f"{base}/uploads/{job['upload_id']}"
            response = _call("GET", url, headers=session.http_headers())
            if response.status_code == 404:  # expiré côté serveur : on repart de zéro
                job["upload_id"] = None
                failures += 1
                if failures >= _ATTEMPTS:
                    response.raise_for_status()
                continue
            response.raise_for_status()
            status = response.json()

            with open(spool_path(), "rb") as handle:
                while not status.get("file_id"):
                    offset = int(status["offset"])
                    progress(offset, total)
                    handle.seek(offset)
                    response = _call(
                        "PUT",
                        f"{url}?offset={offset}",
                        data=handle.read(PIECE_SIZE),
                        headers={**session.http_headers(), "Content-Type": "application/octet-stream"},
                    )
                    response.raise_for_status()
                    status = response.json()
                    if int(status["offset"]) <= offset and not status.get("file_id"):
                        raise requests.ConnectionError("l'envoi n'avance pas")
                    failures = 0
            return status["file_id"]

        except (requests.ConnectionError, requests.Timeout):
            failures += 1
            if failures >= _ATTEMPTS:
                raise
            time.sleep(Config["network"]["reconnect_backoff_seconds"] * failures)
