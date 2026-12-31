"""/upload et /download."""

from __future__ import annotations

import mimetypes
import threading
from math import ceil
from pathlib import Path

import requests

from anonymous import _core
from anonymous.client.crypto import b64d, b64e, file_keyring
from anonymous.client import net
from anonymous.client import incoming, session, state, ui, uploads
from anonymous.client.config import Config
from anonymous.client.framing import frame_chunks, unframe_stream
from anonymous.client.media import decrypt_file_chunks, encrypt_file_chunks, save_stream_to_path
from anonymous.client.protocol import FileMetadataPayload
from anonymous.client.text import safe_filename

# ============================================================
# COMMANDE : /upload et /download
# ============================================================

def handle_upload(path_str: str) -> None:
    with state.state_lock:
        keyring = state.keyring
        base_url = state.server_url
        room_name = state.current_room_name

    if base_url is None or keyring is None:
        ui.show_system_message("Connectez-vous et rejoignez un salon d'abord.")
        return

    path = Path(path_str).expanduser()
    if not path.is_file() or path.stat().st_size == 0:
        ui.show_system_message(f"Fichier introuvable ou vide : {path}")
        return

    if uploads.load_pending():
        ui.show_system_message("Un envoi est en attente : /upload resume ou /upload abandon.")
        return

    try:
        epoch = 0
        own_keys = file_keyring()
        size = chunk_count = 0
        with open(path, "rb") as source, open(uploads.spool_path(), "wb") as spool:
            file_nonce, _, chunks = encrypt_file_chunks(source, own_keys, epoch)
            for block in frame_chunks(chunks):
                spool.write(block)
            size = source.tell()
        chunk_count = max(1, ceil(size / (1024 * 1024)))
    except (OSError, ValueError) as error:
        uploads.clear_pending()
        ui.show_system_message(f"Erreur d'upload : {error}")
        return

    mime_type, _ = mimetypes.guess_type(path.name)
    job = {
        "server": base_url,
        "room": room_name,
        "upload_id": None,
        "meta": {
            "filename": path.name,
            "mime_type": mime_type or "application/octet-stream",
            "size_bytes": size,
            "chunk_count": chunk_count,
            "file_nonce": file_nonce.hex(),
            "epoch": epoch,
            "file_key": b64e(own_keys.room.secret.export()),
        },
    }
    uploads.save_pending(job)
    _start_transfer(job)


def handle_resume() -> None:
    job = uploads.load_pending()
    if job is None:
        ui.show_system_message("Aucun envoi à reprendre.")
        return
    with state.state_lock:
        same = (state.server_url, state.current_room_name) == (job["server"], job["room"])
    if not same:
        ui.show_system_message(f"Reprise : connectez-vous à {job['server']}, salon '{job['room']}'.")
        return
    _start_transfer(job)


def handle_abandon() -> None:
    if _transfer_running.locked():
        ui.show_system_message("Envoi en cours : attendez son échec ou sa fin.")
        return
    uploads.clear_pending()
    ui.show_system_message("Envoi en attente supprimé.")


_transfer_running = threading.Lock()


def _start_transfer(job: dict) -> None:
    if not _transfer_running.acquire(blocking=False):
        ui.show_system_message("Un envoi est déjà en cours.")
        return

    def worker():
        label = f"Envoi {job['meta']['filename']}"
        try:
            file_id = uploads.transfer(job, lambda done, total: ui.set_progress(label, done, total))
            with state.state_lock:
                same = (state.server_url, state.current_room_name) == (job["server"], job["room"])
            if not same:
                ui.show_system_message("Salon changé : revenez-y puis /upload resume.")
                return
            meta = FileMetadataPayload(file_id=file_id, **job["meta"])
            response = session.send_payload(job["server"], meta.encode(), "file")
            uploads.clear_pending()
            ui.add_local_message(incoming.prepare_incoming(response.json()))
            ui.show_system_message(f"Fichier envoyé : {meta.filename}")
        except requests.HTTPError as error:
            detail = error.response.text if error.response is not None else str(error)
            ui.show_system_message(f"Upload refusé : {detail} (/upload resume ou abandon)")
        except Exception as error:
            ui.show_system_message(f"Envoi interrompu : {error} — /upload resume")
        finally:
            _transfer_running.release()
            ui.clear_progress(label)

    threading.Thread(target=worker, daemon=True).start()


def _human_size(size_bytes: int) -> str:
    value = float(size_bytes)
    for unit in ("o", "Ko", "Mo", "Go"):
        if value < 1024 or unit == "Go":
            return f"{value:.0f} {unit}" if unit == "o" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Go"


def _last_file_id() -> str | None:
    with state.messages_lock:
        for entry in reversed(state.messages):
            if entry.get("file_meta"):
                try:
                    return FileMetadataPayload.decode(entry["file_meta"].encode("utf-8")).file_id
                except Exception:
                    continue
    return None


def _resolve_file_id_from_room_seq(reference: str) -> str | None:
    """`/download 7` est bien plus pratique que de recopier un file_id
    (UUID long et jamais affiché nulle part côté UI) : si `reference`
    est un nombre, on cherche le message-fichier portant ce `room_seq`
    (le même `#N` que celui affiché devant le message dans le salon).
    Retourne None si ce n'est pas un nombre ou si aucun fichier ne
    correspond — l'appelant retombe alors sur `reference` tel quel
    (compatibilité ascendante avec un vrai file_id collé à la main)."""

    candidate = reference.lstrip("#")
    if not candidate.isdigit():
        return None

    target_seq = int(candidate)
    with state.messages_lock:
        for entry in state.messages:
            if entry.get("room_seq") == target_seq and entry.get("file_meta"):
                try:
                    return FileMetadataPayload.decode(entry["file_meta"].encode("utf-8")).file_id
                except Exception:
                    return None
    return None


def handle_download(file_id: str | None = None) -> None:
    with state.state_lock:
        active_keyring = state.keyring
        base_url = state.server_url

    if base_url is None or active_keyring is None:
        ui.show_system_message("Aucun serveur/salon actif.")
        return

    if file_id is None:
        file_id = _last_file_id()
        if file_id is None:
            ui.show_system_message("Aucun fichier reçu pour l'instant.")
            return

    meta_json = None
    file_epoch = None
    with state.messages_lock:
        for entry in state.messages:
            if entry.get("file_meta"):
                try:
                    candidate = FileMetadataPayload.decode(entry["file_meta"].encode("utf-8"))
                    if candidate.file_id == file_id:
                        meta_json = candidate
                        file_epoch = entry.get("file_epoch")
                        break
                except Exception:
                    continue

    if meta_json is None or file_epoch is None or not meta_json.file_key:
        ui.show_system_message("Métadonnées de fichier introuvables localement.")
        return

    # Prévisualisation avant de télécharger quoi que ce soit.
    ui.show_system_message(
        f"Fichier : {meta_json.filename} — {_human_size(meta_json.size_bytes)} "
        f"— {meta_json.mime_type or 'type inconnu'}"
    )

    default_destination = str(state.store.downloads_dir / safe_filename(meta_json.filename))
    destination_str = ui._prompt_line("Enregistrer sous", default_destination)
    destination = Path(destination_str).expanduser()

    if destination.exists():
        confirm = ui._prompt_line(f"'{destination}' existe déjà, écraser ? (o/N)", "n")
        if confirm.strip().lower() not in ("o", "oui", "y", "yes"):
            ui.show_system_message("Téléchargement annulé.")
            return

    destination.parent.mkdir(parents=True, exist_ok=True)

    def worker():
        label = f"Réception {meta_json.filename}"
        try:
            response = requests.get(
                f"{base_url}/files/{file_id}", proxies=net.proxies(f"{base_url}/files/{file_id}"),
                headers=session.http_headers(),
                stream=True,
                timeout=None,
            )
            response.raise_for_status()

            raw_chunks = response.iter_content(chunk_size=65536)
            encrypted_chunks = unframe_stream(raw_chunks)

            plain_chunks = decrypt_file_chunks(
                encrypted_chunks,
                file_keyring(_core.SecretKey.from_bytes(b64d(meta_json.file_key))),
                0,
                bytes.fromhex(meta_json.file_nonce),
                meta_json.chunk_count,
            )

            def counted():
                done = 0
                for chunk in plain_chunks:
                    done += len(chunk)
                    ui.set_progress(label, done, meta_json.size_bytes)
                    yield chunk

            save_stream_to_path(counted(), destination, Config["network"]["max_download_size_bytes"])

            ui.show_system_message(
                f"Téléchargé : {destination} (ouvrez-le manuellement, "
                "il ne sera jamais lancé automatiquement)"
            )

        except Exception as error:
            ui.show_system_message(f"Erreur de téléchargement : {error}")
        finally:
            ui.clear_progress(label)

    threading.Thread(target=worker, daemon=True).start()
