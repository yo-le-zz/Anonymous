"""/room invite (QR code) et /room import."""

from __future__ import annotations

from anonymous.client import qr, session, state, ui
from anonymous.client.crypto import Room


def handle_room_invite(args: list[str]) -> None:
    with state.state_lock:
        name = args[0] if args else state.current_room_name
    room = state.store.load_rooms().get(name) if name else None
    if room is None:
        ui.show_system_message("Aucun salon à partager : /room invite <nom>")
        return

    invite = room.to_invite()
    ui.show_system_message(f"Invitation au salon '{name}'. SECRÈTE : qui la voit peut lire le salon.")
    for line in qr.render(invite):
        ui.show_system_message(line)
    ui.show_system_message(invite)
    ui.show_system_message("Destinataire : /room import <invitation> [nom]. Agrandissez le terminal si le QR est coupé.")
    if state.store.get_access_token(name):
        ui.show_system_message("Salon protégé : transmettez aussi le mot de passe (/room password).")


def handle_room_import(args: list[str]) -> None:
    if not args:
        ui.show_system_message("Utilisation : /room import <invitation> [nom]")
        return
    name = args[1] if len(args) > 1 else "invite"
    if name in state.store.load_rooms():
        ui.show_system_message(f"Un salon '{name}' existe déjà : choisissez un autre nom.")
        return
    try:
        room = Room.from_invite(args[0])
    except ValueError as error:
        ui.show_system_message(f"Invitation refusée : {error}")
        return

    state.store.save_room(name, room)
    session.set_room(name, room)
    ui.show_system_message(f"Salon '{name}' importé. Empreinte : {room.fingerprint()}")
