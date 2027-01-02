"""Canal MLS d'un salon, superposé au chiffrement par la clé de salon.

Un message est chiffré par MLS (confidentialité persistante) PUIS avec la clé
du salon (seuls ceux qui la détiennent peuvent entrer dans le groupe). Le
serveur ne fait qu'ordonner les commits : un seul par époque.
"""

from __future__ import annotations

import collections
import secrets
import threading

import requests

from anonymous import _core
from anonymous.client import net, session
from anonymous.client.crypto import DecryptionError, Room
from anonymous.common import wire

ROTATE_EVERY = 50  # messages envoyés avant de renouveler ses clés
_ATTEMPTS = 6
_CACHE = 2000
ALGORITHM = "AES-256-GCM"


class GroupError(RuntimeError):
    pass


class Channel:
    def __init__(self, base_url: str, room_name: str, room: Room):
        self.base_url = base_url
        self.name = room_name
        self.key = room.secret.derive(room.room_id, b"anonymous/v4/mls-handshake")
        self.member: _core.MlsMember | None = None
        self.generation: str | None = None
        self._sent = 0
        # Un message MLS ne se déchiffre qu'une fois (et jamais par son auteur).
        self._clear: collections.OrderedDict[str, bytes] = collections.OrderedDict()
        self._lock = threading.RLock()

    # -- transport ---------------------------------------------------------

    def _url(self) -> str:
        return f"{self.base_url}/mls/{self.name}"

    def _fetch(self) -> dict:
        since = self.member.epoch if self.member else 0
        url = self._url()
        response = requests.get(
            url,
            params={"since": since},
            headers=session.room_headers(self.name),
            proxies=net.proxies(url),
            timeout=30,
        )
        response.raise_for_status()
        return response.json()

    def _publish(self, generation: str, epoch: int, commit: bytes, group_info: bytes) -> bool:
        """`False` si un autre membre a été plus rapide."""
        url = self._url()
        body = {
            "session_id": session.current_session_id(),
            "generation": generation,
            "epoch": epoch,
            "commit": self._seal(commit, generation, epoch, "commit") if commit else "",
            "group_info": self._seal(group_info, generation, epoch, "info"),
        }
        response = requests.post(
            url, json=body, headers=session.room_headers(self.name), proxies=net.proxies(url), timeout=30
        )
        if response.status_code == 409:
            return False
        if response.status_code == 401:
            session.establish_session(self.base_url)
            return False
        response.raise_for_status()
        return True

    def _seal(self, data: bytes, generation: str, epoch: int, kind: str) -> str:
        nonce, sealed = self.key.seal(ALGORITHM, data, wire.encode_fields(self.name, generation, epoch, kind))
        return wire.b64e(nonce + sealed)

    def _open(self, blob: str, generation: str, epoch: int, kind: str) -> bytes:
        raw = wire.b64d(blob)
        aad = wire.encode_fields(self.name, generation, epoch, kind)
        return self.key.open(ALGORITHM, raw[: wire.NONCE_SIZE], raw[wire.NONCE_SIZE :], aad)

    # -- appartenance ------------------------------------------------------

    def sync(self) -> None:
        """Rejoint le groupe si nécessaire et applique les commits manquants."""
        with self._lock:
            for _ in range(_ATTEMPTS):
                state = self._fetch()
                try:
                    if self._apply(state):
                        return
                except (ValueError, KeyError, TypeError) as error:
                    if self.member is None:
                        raise GroupError(f"groupe illisible (mauvais mot de passe ?) : {error}") from error
                    self.member = None  # état divergent : on rejoint à nouveau
            raise GroupError("impossible de rejoindre le groupe, réessayez.")

    def _apply(self, state: dict) -> bool:
        member = _core.MlsMember(secrets.token_bytes(16))
        generation = state["generation"]

        if generation is None:  # personne : on fonde le groupe
            generation = secrets.token_hex(16)
            if not self._publish(generation, 0, b"", member.create()):
                return False
            self.member, self.generation = member, generation
            return True

        epoch = int(state["epoch"])
        if self.member is not None and generation == self.generation:
            commits = state["commits"]
            if [c["epoch"] for c in commits] == list(range(self.member.epoch + 1, epoch + 1)):
                for commit in commits:
                    self.member.process(self._open(commit["data"], generation, commit["epoch"], "commit"))
                return True
            self.member = None  # trop de retard

        info = self._open(state["group_info"], generation, epoch, "info")
        commit, new_info = member.join(info)
        if not self._publish(generation, epoch + 1, commit, new_info):
            self.member = None
            return False
        self.member, self.generation = member, generation
        return True

    def _rotate(self) -> None:
        commit = self.member.update()
        epoch = self.member.epoch + 1
        # Le GroupInfo de la nouvelle époque n'existe qu'après application.
        try:
            previous = self._fetch()
            if previous["generation"] == self.generation and previous["epoch"] == epoch - 1:
                info = self.member.confirm()
                if not self._publish(self.generation, epoch, commit, info):
                    self.member = None  # commit refusé : on rejoindra
            else:
                self.member.abort()
        except (requests.RequestException, ValueError):
            self.member = None
            raise

    # -- messages ----------------------------------------------------------

    def encrypt(self, data: bytes) -> bytes:
        with self._lock:
            self.sync()
            if self._sent >= ROTATE_EVERY:
                self._sent = 0
                self._rotate()
                self.sync()
            self._sent += 1
            return self.member.encrypt(data)

    def remember(self, key: str, data: bytes) -> None:
        with self._lock:
            self._clear[key] = data
            while len(self._clear) > _CACHE:
                self._clear.popitem(last=False)

    def decrypt(self, key: str, blob: bytes) -> bytes:
        """`key` identifie le message (son nonce) pour les relectures."""
        with self._lock:
            if key in self._clear:
                return self._clear[key]
            for attempt in range(2):
                try:
                    if self.member is None:
                        raise ValueError("hors du groupe")
                    data = self.member.process(blob)
                    if data is None:
                        break
                    self.remember(key, data)
                    return data
                except ValueError:
                    epoch = _core.MlsMember.message_epoch(blob)
                    # Inutile d'interroger le serveur pour un message d'une
                    # époque déjà connue : il restera illisible.
                    known = self.member is not None and (epoch is None or epoch <= self.member.epoch)
                    if attempt or known:
                        break
                    try:
                        self.sync()
                    except (requests.RequestException, GroupError):
                        break
            raise DecryptionError("message antérieur à votre arrivée ou illisible.")

    def describe(self) -> str:
        with self._lock:
            if self.member is None:
                return "Groupe : pas encore rejoint."
            return (
                f"Groupe MLS : {self.member.members} membre(s), époque {self.member.epoch}, "
                f"empreinte {self.member.fingerprint()}"
            )
