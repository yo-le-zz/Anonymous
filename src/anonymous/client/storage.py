"""
Stockage local des secrets du client Anonymous.

RÈGLE ABSOLUE : aucune clé privée, aucun secret de salon, ne quitte
jamais ce dossier local. Rien de ce qui est écrit ici n'est envoyé au
serveur.

Emplacement (respecte la spécification XDG Base Directory) :

    $XDG_DATA_HOME/anonymous/          (par défaut ~/.local/share/anonymous/)

Permissions :

    dossier   -> 0700
    secrets   -> 0600
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import tempfile
from pathlib import Path

from anonymous import _core
from anonymous.client.crypto import Room, b64d, b64e

DIR_MODE = 0o700
_VAULT_AAD = b"anonymous/rooms/v1"


class StoreLocked(Exception):
    """`rooms.json` est chiffré et la phrase secrète manque ou est fausse."""


def data_home() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")

    if xdg:
        base = Path(xdg)
    else:
        base = Path.home() / ".local" / "share"

    return base / "anonymous"


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)

    try:
        os.chmod(path, DIR_MODE)
    except OSError:
        pass


def _write_secret(path: Path, content: str) -> None:
    """Écriture atomique : fichier temporaire 0600 puis renommage."""
    _ensure_dir(path.parent)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")  # créé en 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _check_permissions_warning(path: Path) -> str | None:
    """Retourne un avertissement si les permissions du fichier sont
    plus permissives que prévu (utile après une restauration de
    sauvegarde ou un montage sur un système de fichiers exotique)."""

    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None

    if mode & 0o077:
        return (
            f"Attention : {path} a des permissions trop larges ({oct(mode)}). "
            "Recommandé : chmod 600."
        )

    return None


class ClientStore:
    def __init__(self, base_dir: Path | None = None):
        self.base_dir = base_dir or data_home()
        _ensure_dir(self.base_dir)
        self._vault: tuple[_core.SecretKey, bytes] | None = None

    # -------------------- chiffrement au repos --------------------

    def is_encrypted(self) -> bool:
        try:
            raw = json.loads(self.rooms_file.read_text())
        except (OSError, ValueError):
            return False
        return isinstance(raw, dict) and "vault" in raw

    def unlock(self, passphrase: str) -> bool:
        try:
            vault = json.loads(self.rooms_file.read_text())["vault"]
            salt = b64d(vault["salt"])
            key = _core.derive_password_key(passphrase.encode("utf-8"), salt)
            key.open("AES-256-GCM", b64d(vault["nonce"]), b64d(vault["data"]), _VAULT_AAD)
        except (OSError, KeyError, TypeError, ValueError):
            return False
        self._vault = (key, salt)
        return True

    def set_passphrase(self, passphrase: str | None) -> None:
        """Chiffre `rooms.json` (ou le déchiffre avec `None`)."""
        raw = self._read_raw()  # lève StoreLocked plutôt que d'écraser
        if passphrase is None:
            self._vault = None
        else:
            salt = secrets.token_bytes(16)
            self._vault = (_core.derive_password_key(passphrase.encode("utf-8"), salt), salt)
        self._write_raw(raw)

    def _read_raw(self) -> dict:
        if not self.rooms_file.exists():
            return {}
        raw = json.loads(self.rooms_file.read_text())
        if not (isinstance(raw, dict) and "vault" in raw):
            return raw
        if self._vault is None:
            raise StoreLocked("rooms.json est chiffré.")
        try:
            vault = raw["vault"]
            clear = self._vault[0].open(
                "AES-256-GCM", b64d(vault["nonce"]), b64d(vault["data"]), _VAULT_AAD
            )
            return json.loads(clear)
        except (KeyError, TypeError, ValueError) as error:
            raise StoreLocked("rooms.json illisible avec cette phrase secrète.") from error

    def _write_raw(self, raw: dict) -> None:
        content = json.dumps(raw, indent=2)
        if self._vault is not None:
            key, salt = self._vault
            nonce, data = key.seal("AES-256-GCM", content.encode("utf-8"), _VAULT_AAD)
            content = json.dumps({"vault": {"salt": b64e(salt), "nonce": b64e(nonce), "data": b64e(data)}})
        _write_secret(self.rooms_file, content)

    # -------------------- rooms --------------------

    @property
    def rooms_file(self) -> Path:
        return self.base_dir / "rooms.json"

    def load_rooms(self) -> dict[str, Room]:
        path = self.rooms_file

        if not path.exists():
            return {}

        warning = _check_permissions_warning(path)
        if warning:
            print(warning)

        try:
            raw = self._read_raw()
        except (ValueError, OSError):
            return {}

        rooms: dict[str, Room] = {}

        for name, entry in raw.items():
            try:
                rooms[name] = Room.from_invite(entry["invite"])
            except (KeyError, ValueError):
                continue

        return rooms

    def _load_raw_rooms(self) -> dict:
        path = self.rooms_file

        if not path.exists():
            return {}

        try:
            raw = self._read_raw()
            for entry in raw.values():
                entry.pop("server_password", None)  # mot de passe en clair de la v1
            return raw
        except (json.JSONDecodeError, OSError, AttributeError, TypeError):
            return {}

    def get_access_token(self, name: str) -> str | None:
        """Mot de passe de SALON côté serveur (contrôle d'accès au
        canal), distinct du secret de chiffrement de bout en bout. Lu
        depuis le même fichier local protégé (0600) que les invitations
        — voir docs/crypto.md pour la distinction entre les deux."""

        entry = self._load_raw_rooms().get(name)
        return entry.get("access_token") if entry else None

    def save_room(self, name: str, room: Room, access_token: str | None = None) -> None:
        """Enregistre le secret de salon (E2EE) et, optionnellement, le
        mot de passe de SALON côté serveur pour ce nom. Si
        `access_token` n'est pas fourni, un mot de passe déjà
        enregistré pour ce nom est conservé tel quel."""

        raw = self._load_raw_rooms()
        existing_password = raw.get(name, {}).get("access_token") if name in raw else None

        raw[name] = {
            "invite": room.to_invite(),
            "access_token": access_token if access_token is not None else existing_password,
        }

        self._write_raw(raw)

    def delete_room(self, name: str) -> bool:
        raw = self._load_raw_rooms()

        if name not in raw:
            return False

        del raw[name]
        self._write_raw(raw)
        return True

    # -------------------- servers --------------------

    @property
    def servers_file(self) -> Path:
        return self.base_dir / "servers.json"

    def load_servers(self) -> dict[str, dict]:
        path = self.servers_file

        if not path.exists():
            return {}

        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return {}

    def save_server(self, name: str, url: str, room_name: str | None) -> None:
        servers = self.load_servers()
        servers[name] = {"url": url, "room": room_name}
        _write_secret(self.servers_file, json.dumps(servers, indent=2))

    # -------------------- échanges de clés --------------------

    def save_exchange_code(self, label: str, code: str) -> Path:
        path = self.base_dir / f"echange-{label}.txt"
        _write_secret(path, code + "\n")
        return path

    def read_exchange_code(self, source: str) -> str:
        path = Path(source).expanduser()
        if path.stat().st_size > 16 * 1024:
            raise ValueError("fichier trop volumineux pour un code d'échange.")
        return path.read_text(encoding="ascii").strip()

    # -------------------- downloads --------------------

    @property
    def downloads_dir(self) -> Path:
        # VRAI dossier Téléchargements de l'utilisateur, pas un
        # sous-dossier caché de `base_dir` (XDG data home) — celui-ci
        # n'est jamais ce que quelqu'un attend comme destination par
        # défaut, et était un vrai bug (fichiers "introuvables" après
        # téléchargement). `~/Downloads` est la convention sur Windows
        # ET sur Linux/macOS (pas besoin de distinguer les plateformes).
        # Si ce dossier n'existe pas pour une raison quelconque, on
        # retombe sur le dossier personnel plutôt que de créer un
        # `Downloads` surprise là où l'utilisateur n'en a pas.
        downloads = Path.home() / "Downloads"
        if downloads.is_dir():
            return downloads

        try:
            downloads.mkdir(parents=True, exist_ok=True)
            return downloads
        except OSError:
            return Path.home()
