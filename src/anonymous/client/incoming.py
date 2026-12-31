"""Déchiffrement des enveloppes reçues."""

from __future__ import annotations

import json

from anonymous.client import session
from anonymous.client import state
from anonymous.client.crypto import DecryptionError, Envelope, decrypt_message, verify_sender
from anonymous.client.crypto import parse_key_id as _parse_key_id_public
from anonymous.client.protocol import FileMetadataPayload, ReactionPayload, TextPayload

# ============================================================
# PRÉPARATION DES MESSAGES POUR AFFICHAGE
# ============================================================

def _format_display_name(anonymous_number, my_number) -> str:
    """Numéro pseudonyme de session, PAS un username (voir docs/crypto.md).
    Affiche "Vous / Anonymous #NNNNNN" pour les messages de la propre
    session courante, "Anonymous #NNNNNN" sinon — sauf si un pseudo
    LOCAL a été défini pour ce numéro (/nick), auquel cas il est
    utilisé à la place, avec sa couleur (voir draw_chat)."""

    if anonymous_number is None:
        return "Anonymous #??????"

    nickname_entry = state.local_nicknames.get(anonymous_number)
    label = nickname_entry[0] if nickname_entry else f"Anonymous #{anonymous_number:06d}"

    if my_number is not None and anonymous_number == my_number:
        return f"Vous / {label}"

    return label


def prepare_incoming(envelope_dict: dict) -> dict:
    """Tente de déchiffrer une enveloppe reçue du serveur. Un message
    qu'on ne peut pas déchiffrer (mauvais salon / epoch inconnue /
    corrompu) est affiché comme indisponible, jamais comme une
    erreur serveur : le serveur n'a fait que relayer un blob opaque."""

    entry = {
        "id": envelope_dict.get("id"),
        # Numéro affiché à l'utilisateur ("#N"), propre à CHAQUE salon
        # (pas un id global) — voir ROOM_SEQ_TYPES côté serveur. None
        # pour tout ce qui n'en consomme pas (réactions notamment) :
        # elles ne doivent jamais apparaître comme une ligne numérotée.
        "room_seq": envelope_dict.get("room_seq"),
        "created_at": envelope_dict.get("created_at", ""),
        "anonymous_number": envelope_dict.get("anonymous_number"),
        "expires_at": envelope_dict.get("expires_at"),
    }

    with state.state_lock:
        active_keyring = state.keyring
        my_number = state.own_anonymous_number

    entry["display_name"] = _format_display_name(entry["anonymous_number"], my_number)

    if active_keyring is None:
        entry["content"] = "[aucun salon actif — /room use pour en choisir un]"
        entry["unavailable"] = True
        return entry

    try:
        envelope = Envelope.from_dict(envelope_dict)
    except (KeyError, ValueError):
        entry["content"] = "[message chiffré indisponible]"
        entry["unavailable"] = True
        return entry

    try:
        signed_room = str(envelope_dict.get("signed_room") or envelope_dict.get("room") or "")
        sender = verify_sender(signed_room, envelope)
        if sender is None:
            entry["content"] = "[message rejeté : signature de l'auteur absente ou invalide]"
            entry["unavailable"] = True
            return entry
        plaintext = decrypt_message(active_keyring, envelope)
        channel = session.ensure_channel()
        if channel is not None:  # pas de repli : un message hors MLS est refusé
            plaintext = channel.decrypt(envelope.nonce, plaintext)
    except DecryptionError:
        entry["content"] = "[message chiffré indisponible]"
        entry["unavailable"] = True
        return entry

    entry["sender"] = sender
    number = entry["anonymous_number"]
    if isinstance(number, int) and state.sender_keys.setdefault(number, sender) != sender:
        entry["display_name"] += " ⚠ clé différente"

    if envelope.type == "msg":
        try:
            payload = TextPayload.decode(plaintext)
            # `reply_to` est purement indicatif (voir protocol.py) :
            # jamais vérifié, juste un confort d'affichage.
            if payload.reply_to is not None:
                entry["content"] = f"↳ (#{payload.reply_to}) {payload.body}"
            else:
                entry["content"] = payload.body
        except (json.JSONDecodeError, KeyError):
            entry["content"] = "[message chiffré indisponible]"
            entry["unavailable"] = True
        return entry

    if envelope.type == "reaction":
        try:
            reaction = ReactionPayload.decode(plaintext)
            entry["content"] = f"{reaction.emoji} en réaction à #{reaction.target_id}"
            entry["is_reaction"] = True
            entry["reaction_emoji"] = reaction.emoji
            entry["reaction_target_id"] = reaction.target_id
        except (json.JSONDecodeError, KeyError):
            entry["content"] = "[réaction indisponible]"
            entry["unavailable"] = True
        return entry

    if envelope.type == "file":
        try:
            meta = FileMetadataPayload.decode(plaintext)
            kind = "Image" if meta.mime_type.startswith("image/") else (
                "Video" if meta.mime_type.startswith("video/") else "File"
            )
            # On n'affiche plus le file_id brut (UUID illisible, jamais
            # utile à l'utilisateur) : /download tout court (dernier
            # fichier) ou /download #N (ce numéro, via room_seq) suffit.
            entry["content"] = f"[{kind}] {meta.filename} ({meta.size_bytes} octets) — /download"
            entry["file_meta"] = meta.encode().decode("utf-8")
            # L'epoch utilisée pour chiffrer les blocs du fichier est la
            # même que celle du message d'enveloppe qui transporte ses
            # métadonnées : on la garde pour pouvoir re-dériver la même
            # clé de fichier au moment du téléchargement.
            _, epoch = _parse_key_id_public(envelope.key_id)
            entry["file_epoch"] = epoch if meta.epoch is None else meta.epoch
        except (json.JSONDecodeError, KeyError):
            entry["content"] = "[message chiffré indisponible]"
            entry["unavailable"] = True
        return entry

    entry["content"] = "[type de message inconnu]"
    entry["unavailable"] = True
    return entry
