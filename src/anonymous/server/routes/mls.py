"""Ordonnancement des groupes MLS : un seul commit accepté par époque.

Le serveur ne stocke que des blocs chiffrés, en mémoire. Un groupe sans abonné
est oublié : le suivant en fonde un nouveau.
"""

from __future__ import annotations

import collections
import dataclasses
import time

from fastapi import APIRouter, HTTPException, Request

from anonymous.server import access, state
from anonymous.server.protocol import MlsPublishRequest
from anonymous.server.routes.realtime import broadcast

router = APIRouter()
KEPT_COMMITS = 64
IDLE_SECONDS = 30
MAX_GROUPS = 1000


@dataclasses.dataclass
class Group:
    generation: str
    epoch: int
    group_info: str
    commits: collections.deque = dataclasses.field(
        default_factory=lambda: collections.deque(maxlen=KEPT_COMMITS)
    )
    touched: float = dataclasses.field(default_factory=time.monotonic)


groups: dict[str, Group] = {}


def _live(room: str) -> Group | None:
    group = groups.get(room)
    if group and not state._active_sockets.get(room) and time.monotonic() - group.touched > IDLE_SECONDS:
        del groups[room]
        return None
    return group


def _authorize(room: str, request: Request) -> str:
    access._require_auth(request.headers.get("authorization"))
    return access._resolve_room(room, access.room_password_from(request.headers), access._client_ip(request))


@router.get("/mls/{room}")
def read_group(room: str, request: Request, since: int = 0):
    group = _live(_authorize(room, request))
    if group is None:
        return {"generation": None}
    return {
        "generation": group.generation,
        "epoch": group.epoch,
        "group_info": group.group_info,
        "commits": [c for c in list(group.commits) if c["epoch"] > since],
    }


@router.post("/mls/{room}")
async def publish(room: str, data: MlsPublishRequest, request: Request):
    name = _authorize(room, request)
    if state.session_registry.get(data.session_id) is None:
        raise HTTPException(status_code=401, detail="session inconnue ou expirée.")

    # Aucun « await » entre le contrôle et l'écriture.
    group = _live(name)
    if data.epoch == 0 and not data.commit and group is None:
        if len(groups) >= MAX_GROUPS:
            raise HTTPException(status_code=503, detail="trop de groupes actifs.")
        groups[name] = Group(data.generation, 0, data.group_info)
    elif group and data.commit and data.generation == group.generation and data.epoch == group.epoch + 1:
        group.epoch, group.group_info, group.touched = data.epoch, data.group_info, time.monotonic()
        group.commits.append({"epoch": data.epoch, "data": data.commit})
    else:
        raise HTTPException(status_code=409, detail="le groupe a changé.")

    await broadcast({"type": "mls", "epoch": data.epoch}, room=name)
    return {"epoch": data.epoch}
