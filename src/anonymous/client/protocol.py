"""
Structures du contenu en clair échangé UNE FOIS déchiffré localement,
et constantes du protocole réseau (chemins HTTP/WS, tailles de bloc).

Rien dans ce module n'est jamais envoyé au serveur en clair : le
serveur ne voit que des `Envelope` (voir crypto.py), jamais les
structures ci-dessous.
"""

from __future__ import annotations

import dataclasses
import json
import re
from typing import Literal
from urllib.parse import urlencode

FILE_CHUNK_SIZE = 1024 * 1024  # 1 Mo par bloc chiffré indépendamment

WS_PATH = "/ws"
HTTP_MESSAGES_PATH = "/messages"
HTTP_UPLOAD_PATH = "/files"
HTTP_DOWNLOAD_PATH = "/files/{file_id}"
HTTP_SERVER_INFO_PATH = "/server-info"


def _object(data: bytes) -> dict:
    """Contenu déchiffré : il vient d'un pair, sa forme n'est pas garantie."""
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, RecursionError) as error:
        raise KeyError("contenu illisible") from error
    if not isinstance(parsed, dict):
        raise KeyError("contenu inattendu")
    return parsed


def _file_id(value: object) -> str:
    """Un identifiant est inséré dans une URL : alphabet strict."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ValueError("identifiant de fichier invalide")
    return value


@dataclasses.dataclass
class TextPayload:
    kind: Literal["text"] = "text"
    body: str = ""
    # Référence à un message existant (voir /reply). Purement
    # indicative et *jamais* vérifiée par le serveur : il n'a pas le
    # texte en clair, donc pas de moyen de vérifier que la référence
    # est cohérente. Ce n'est qu'un confort d'affichage côté client
    # (voir docs/crypto.md, "Fonctionnalités indicatives").
    reply_to: int | None = None

    def encode(self) -> bytes:
        return json.dumps(
            {"kind": self.kind, "body": self.body, "reply_to": self.reply_to}
        ).encode("utf-8")

    @staticmethod
    def decode(data: bytes) -> "TextPayload":
        parsed = _object(data)
        reply_to = parsed.get("reply_to")
        return TextPayload(
            body=str(parsed.get("body", "")), reply_to=reply_to if isinstance(reply_to, int) else None
        )


@dataclasses.dataclass
class ReactionPayload:
    """Une réaction est un mini-message chiffré à part entière (type
    d'enveloppe `reaction`), référençant l'id du message ciblé. Le
    serveur voit le TYPE (pour appliquer `[features] reactions_enabled`)
    mais jamais l'émoji ni la cible : les deux sont chiffrés."""

    kind: Literal["reaction"] = "reaction"
    emoji: str = ""
    target_id: int = 0

    def encode(self) -> bytes:
        return json.dumps(
            {"kind": self.kind, "emoji": self.emoji, "target_id": self.target_id}
        ).encode("utf-8")

    @staticmethod
    def decode(data: bytes) -> "ReactionPayload":
        parsed = _object(data)
        target_id = parsed.get("target_id")
        return ReactionPayload(
            emoji=str(parsed.get("emoji", ""))[:16], target_id=target_id if isinstance(target_id, int) else 0
        )


@dataclasses.dataclass
class FileMetadataPayload:
    """Métadonnées chiffrées d'un fichier. Le nom réel et le type ne
    sont jamais connus du serveur : seul un `file_id` aléatoire
    (attribué par le serveur au moment de l'upload, sans lien avec le
    contenu) permet de retrouver les blocs chiffrés."""

    kind: Literal["file"] = "file"
    file_id: str = ""
    filename: str = ""
    mime_type: str = ""
    size_bytes: int = 0
    chunk_count: int = 0
    file_nonce: str = ""  # base64, sert de sel de dérivation de clé
    epoch: int | None = None  # epoch de la clé du fichier
    file_key: str = ""

    def encode(self) -> bytes:
        return json.dumps(dataclasses.asdict(self)).encode("utf-8")

    @staticmethod
    def decode(data: bytes) -> "FileMetadataPayload":
        parsed = _object(data)
        try:
            return FileMetadataPayload(
                file_id=_file_id(parsed["file_id"]),
                filename=str(parsed["filename"]),
                mime_type=str(parsed.get("mime_type", "")),
                size_bytes=int(parsed["size_bytes"]),
                chunk_count=int(parsed["chunk_count"]),
                file_nonce=str(parsed["file_nonce"]),
                file_key=str(parsed.get("file_key") or "")[:64],
                epoch=None if parsed.get("epoch") is None else int(parsed["epoch"]),
            )
        except (TypeError, ValueError) as error:
            raise KeyError("métadonnées de fichier invalides") from error


def build_ws_url(base_http_url: str, room: str | None = None) -> str:
    """Convertit http(s) en ws(s). Le jeton de salon passe en en-tête, jamais dans l'URL."""
    for http, ws in (("https://", "wss://"), ("http://", "ws://")):
        if base_http_url.startswith(http):
            url = ws + base_http_url[len(http) :] + WS_PATH
            return f"{url}?{urlencode({'room': room})}" if room else url
    raise ValueError("L'URL du serveur doit commencer par http:// ou https://")


def normalize_server_url(raw: str) -> str:
    raw = raw.strip()

    if not raw:
        raise ValueError("URL vide.")

    if not raw.startswith("http://") and not raw.startswith("https://"):
        # Par défaut on suppose http:// pour un usage local/LAN, mais on
        # avertit toujours l'utilisateur (voir commands/connection.py) quand ce n'est
        # pas du https://.
        raw = "http://" + raw

    return raw.rstrip("/")


def is_insecure(server_url: str) -> bool:
    return server_url.startswith("http://")
