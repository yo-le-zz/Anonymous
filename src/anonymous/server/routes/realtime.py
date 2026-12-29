"""Diffusion WebSocket."""

from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from anonymous.server import access, auth, state
from anonymous.server.config import Config
from anonymous.server.ratelimit import SlidingWindowLimiter

router = APIRouter()
typing_limiter = SlidingWindowLimiter(max_events=10, window_seconds=5)


# ============================================================
# BROADCAST WEBSOCKET
# ============================================================

async def broadcast(data: dict, room: str) -> None:
    async with state._sockets_lock:
        sockets = [ws for ws, ws_room in state._active_sockets.items() if ws_room == room]

    dead = []
    for socket in sockets:
        try:
            await socket.send_json(data)
        except Exception:
            dead.append(socket)

    if dead:
        async with state._sockets_lock:
            for socket in dead:
                state._active_sockets.pop(socket, None)


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    authorization = websocket.headers.get("authorization")

    if Config["auth"]["enabled"]:
        token = auth.extract_bearer_token(authorization)
        if not auth.verify_token(token):
            await websocket.close(code=4401)
            return

    room_name = websocket.query_params.get("room") or Config["rooms"]["default_room"]
    room_password = access.room_password_from(websocket.headers)
    ip = websocket.client.host if websocket.client else "unknown"

    try:
        room_name = await asyncio.to_thread(access._resolve_room, room_name, room_password, ip)
    except HTTPException as error:
        await websocket.close(code=4403 if error.status_code in (401, 403) else 4404)
        return

    if not state.connection_counter.try_acquire(ip):
        await websocket.close(code=4429)
        return

    await websocket.accept()

    async with state._sockets_lock:
        state._active_sockets[websocket] = room_name

    try:
        while True:
            # Le principal usage de ce canal (dans le sens client ->
            # serveur) est un signal éphémère "en train d'écrire", qui
            # n'est JAMAIS stocké ni journalisé — voir docs/crypto.md
            # "Fonctionnalités et frontière serveur". La création de
            # message reste toujours via POST /messages.
            raw = await websocket.receive_text()

            if len(raw) > 512:
                # Garde-fou anti-abus (voir docs/server.md "Protection
                # WebSocket") : une frame de contrôle n'a jamais besoin
                # d'être grande. Une frame anormalement longue coupe la
                # connexion plutôt que d'être traitée.
                await websocket.close(code=4400)
                return

            if not Config["features"]["typing_indicators_enabled"]:
                continue

            try:
                control = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue

            if not isinstance(control, dict) or control.get("type") != "typing":
                continue

            sender_session_id = control.get("session_id")
            if not isinstance(sender_session_id, str) or not typing_limiter.allow(str(id(websocket))):
                continue
            sender_info = state.session_registry.get(sender_session_id)

            if sender_info is None:
                continue

            await broadcast(
                {
                    "type": "typing_indicator",
                    "room": room_name,
                    "anonymous_number": sender_info.anonymous_number,
                    # Signal démarré/arrêté (voir docs/crypto.md) : permet
                    # au client d'afficher une indication dynamique façon
                    # "X est en train d'écrire" qui disparaît quand X
                    # arrête, plutôt qu'un simple événement ponctuel.
                    "active": bool(control.get("active", True)),
                },
                room=room_name,
            )
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        typing_limiter.forget(str(id(websocket)))
        async with state._sockets_lock:
            state._active_sockets.pop(websocket, None)
        state.connection_counter.release(ip)
