"""Flux WebSocket temps réel."""

from __future__ import annotations

import asyncio
import json
import time

import websockets

from anonymous.client import net
from anonymous.client import incoming, notify, session, state, ui
from anonymous.client.config import Config
from anonymous.client.protocol import build_ws_url

# ============================================================
# WEBSOCKET
# ============================================================

def _notify_for(entry: dict) -> None:
    enabled = state.notify_enabled
    if enabled is None:
        enabled = Config["notifications"]["enabled"]
    skipped = entry.get("is_reaction") or entry.get("unavailable")
    if enabled and not skipped and entry.get("anonymous_number") != state.own_anonymous_number:
        notify.new_message()


async def websocket_listener_async(my_generation: int):
    backoff = Config["network"]["reconnect_backoff_seconds"]
    max_backoff = Config["network"]["reconnect_backoff_max_seconds"]
    consecutive_failures = 0

    while state.running:
        with state.state_lock:
            if state.ws_generation != my_generation or state.server_url is None:
                return
            base_url = state.server_url
            room_name = state.current_room_name

        url = build_ws_url(base_url, room=room_name or "general")
        headers = session.room_headers(room_name)

        try:
            connector = websockets.connect(
                url, additional_headers=headers, proxy=net.proxy_for(url) or True, ping_interval=20, ping_timeout=20, max_size=256 * 1024
            )

            async with connector as websocket:
                backoff = Config["network"]["reconnect_backoff_seconds"]
                consecutive_failures = 0

                while state.running:
                    with state.state_lock:
                        if state.ws_generation != my_generation:
                            return

                    if state._typing_signal.is_set():
                        state._typing_signal.clear()
                        with state.state_lock:
                            sid = state.session_id
                        if sid is not None:
                            try:
                                await websocket.send(
                                    json.dumps({"type": "typing", "session_id": sid, "active": True})
                                )
                            except Exception:
                                pass

                    if state._typing_stop_signal.is_set():
                        state._typing_stop_signal.clear()
                        with state.state_lock:
                            sid = state.session_id
                        if sid is not None:
                            try:
                                await websocket.send(
                                    json.dumps({"type": "typing", "session_id": sid, "active": False})
                                )
                            except Exception:
                                pass

                    try:
                        raw = await asyncio.wait_for(websocket.recv(), timeout=1)
                    except asyncio.TimeoutError:
                        # Pas de message reçu récemment : on boucle pour
                        # revérifier `ws_generation` (ex. changement de
                        # salon via /room), envoyer un éventuel signal
                        # "en train d'écrire" en attente, et purger les
                        # indicateurs de frappe devenus obsolètes (voir
                        # _prune_stale_typing) sans jamais rester bloqué
                        # indéfiniment dans un `recv()` qui ne reviendra
                        # peut-être jamais tout seul.
                        if ui._prune_stale_typing() and state.screen is not None:
                            ui.draw_chat(state.screen, ui._current_input_text())
                        continue

                    data = json.loads(raw)

                    if data.get("type") == "message_created":
                        entry = incoming.prepare_incoming(data["envelope"])
                        ui.add_local_message(entry)
                        _notify_for(entry)

                        if state.screen is not None:
                            ui.draw_chat(state.screen, ui._current_input_text())

                    elif data.get("type") == "mls" and state.mls is not None:
                        try:
                            await asyncio.to_thread(state.mls.sync)
                        except Exception:  # retenté au prochain message
                            pass

                    elif data.get("type") == "typing_indicator":
                        with state.state_lock:
                            my_number = state.own_anonymous_number
                        number = data.get("anonymous_number")
                        active = data.get("active", True)

                        if number is not None and number != my_number:
                            with state.typing_lock:
                                if active:
                                    state.typing_users[number] = time.monotonic()
                                else:
                                    state.typing_users.pop(number, None)

                            if state.screen is not None:
                                ui.draw_chat(state.screen, ui._current_input_text())

        except Exception as error:
            if not state.running:
                return

            with state.state_lock:
                if state.ws_generation != my_generation:
                    return

            consecutive_failures += 1

            # Ne jamais échouer en silence : après quelques tentatives,
            # on informe clairement l'utilisateur au lieu de laisser
            # croire que "rien ne se passe". Les messages restent
            # envoyables (POST /messages) même si ce flux temps réel
            # est en panne — voir l'écho local optimiste dans
            # send_text_message/handle_upload.
            if consecutive_failures == 3:
                ui.show_system_message(
                    f"⚠ Flux temps réel indisponible ({error}). "
                    "Les messages envoyés fonctionnent toujours ; "
                    "nouvelle tentative en arrière-plan..."
                )

            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, max_backoff)


def websocket_listener(my_generation: int):
    try:
        asyncio.run(websocket_listener_async(my_generation))
    except Exception:
        pass
