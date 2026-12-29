"""Objets partagés du serveur, en mémoire uniquement."""

from __future__ import annotations

import asyncio
import time

from fastapi import WebSocket

from anonymous.server import database, moderation
from anonymous.server import session as session_module
from anonymous.server.config import Config
from anonymous.server.ratelimit import ConnectionCounter, ProgressiveCooldown, SlidingWindowLimiter
from anonymous.server.storage import FileStorage

database.configure(Config["storage"]["database"])
file_storage = FileStorage(
    Config["storage"]["files"],
    Config["files"]["max_file_size"],
    Config["storage"]["max_storage_bytes"],
)

message_limiter = SlidingWindowLimiter(
    max_events=Config["ratelimit"]["messages_per_minute"], window_seconds=60
)
upload_limiter = SlidingWindowLimiter(
    max_events=Config["ratelimit"]["uploads_per_minute"], window_seconds=60
)
session_limiter = SlidingWindowLimiter(
    max_events=Config["ratelimit"]["sessions_per_minute"], window_seconds=60
)
connection_counter = ConnectionCounter(Config["ratelimit"]["max_connections_per_ip"])

# Cooldown progressif (voir docs/server.md "Anti-spam") : un par
# catégorie de limite, pour qu'un abus de messages n'affecte pas le
# cooldown des uploads ou des créations de session.
message_cooldown = ProgressiveCooldown(Config["ratelimit"]["progressive_cooldown_max_seconds"])
upload_cooldown = ProgressiveCooldown(Config["ratelimit"]["progressive_cooldown_max_seconds"])
session_cooldown = ProgressiveCooldown(Config["ratelimit"]["progressive_cooldown_max_seconds"])
_all_cooldowns = [message_cooldown, upload_cooldown, session_cooldown]

if Config["moderation"]["banned_words_enabled"]:
    moderation.load_words(Config["moderation"]["banned_words_file"])

# Registre des sessions éphémères (identité de session Ed25519 + numéro
# "Anonymous #XXXXXX"). Vit UNIQUEMENT en RAM — voir session.py. Un
# redémarrage du serveur (donc de ce module) le vide entièrement.
session_registry = session_module.SessionRegistry(Config["session"]["ttl_seconds"])

_server_started_at = time.time()
_stop_event: asyncio.Event | None = None
_retention_task: asyncio.Task | None = None

# Connexions WebSocket actives, associées au SALON qu'elles écoutent
# (pour ne diffuser un message qu'aux connexions du bon salon). Cette
# table est PUREMENT technique (routage de diffusion) : elle n'est
# jamais journalisée, jamais persistée, et ne relie jamais une
# connexion à un message stocké — voir docs/privacy.md.
_active_sockets: dict[WebSocket, str] = {}
_sockets_lock = asyncio.Lock()


def _apply_ratelimit_config(_changed_sections=None) -> None:
    """Resynchronise les objets de limitation de débit déjà construits
    (leurs attributs sont mutables, mais pas relus dynamiquement depuis
    `Config` à chaque requête pour des raisons de performance) avec la
    configuration actuelle. Appelée après tout rechargement à chaud —
    `/admin/reload` et la revérification périodique automatique (voir
    retention.py) — sans quoi changer `[ratelimit]` dans server.toml
    n'aurait aucun effet tant que le processus n'est pas redémarré."""

    message_limiter.max_events = Config["ratelimit"]["messages_per_minute"]
    upload_limiter.max_events = Config["ratelimit"]["uploads_per_minute"]
    session_limiter.max_events = Config["ratelimit"]["sessions_per_minute"]
    connection_counter.max_per_ip = Config["ratelimit"]["max_connections_per_ip"]

    new_max_cooldown = Config["ratelimit"]["progressive_cooldown_max_seconds"]
    for cooldown in _all_cooldowns:
        cooldown.max_seconds = new_max_cooldown

    session_registry.ttl_seconds = Config["session"]["ttl_seconds"]
