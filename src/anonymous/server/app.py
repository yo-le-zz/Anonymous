"""Construction de l'application et cycle de vie."""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from anonymous import __version__
from anonymous.server import config as config_module
from anonymous.server import database, moderation, state
from anonymous.server.config import Config
from anonymous.server.hardening import SecurityMiddleware
from anonymous.server.retention import run_retention_loop
from anonymous.server.routes import admin, files, messages, mls, realtime, rooms, sessions, web

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("anonymous.server")
_stop_event: asyncio.Event | None = None
_retention_task: asyncio.Task | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _stop_event, _retention_task

    database.init_database()
    logger.info("database initialized")

    _stop_event = asyncio.Event()

    async def _on_temporary_expired():
        """Serveur temporaire (voir `[temporary]`) arrivé en fin de
        vie : purge messages + fichiers puis déclenche l'extinction
        propre du processus. Documenté dans docs/server.md."""

        logger.info("temporary server lifetime reached — wiping data and shutting down")
        try:
            database.delete_all_messages()
            for file_id in database.list_all_files():
                try:
                    state.file_storage.delete(file_id)
                except (ValueError, OSError):
                    pass
                database.delete_file_record(file_id)
        except Exception:
            logger.exception("échec de la purge du serveur temporaire")

        _stop_event.set()
        # Déclenche l'arrêt propre d'Uvicorn en levant un signal
        # d'interruption dans le thread principal.
        import signal

        os.kill(os.getpid(), signal.SIGTERM)

    if Config["temporary"]["enabled"]:
        logger.info(
            "serveur temporaire activé : durée de vie %ds", Config["temporary"]["lifetime_seconds"]
        )

    def _handle_sighup() -> None:
        """`kill -HUP <pid>` (ou `anonymous-server reload` / `systemctl
        reload anonymous-server`) déclenche le même rechargement à
        chaud que `/admin/reload`, sans avoir besoin d'une session
        admin — c'est un accès local au processus, pas réseau."""

        logger.info("SIGHUP reçu — rechargement de la configuration")
        try:
            changed_sections = config_module.reload_hot_fields()
            state._apply_ratelimit_config(changed_sections)
            if Config["moderation"]["banned_words_enabled"]:
                moderation.load_words(Config["moderation"]["banned_words_file"])
        except config_module.ConfigError as error:
            logger.error("SIGHUP : configuration invalide, ignorée : %s", error)

    try:
        import signal

        asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, _handle_sighup)
    except (NotImplementedError, AttributeError, RuntimeError, ValueError):
        # Windows (pas de SIGHUP), ou boucle asyncio qui ne tourne pas
        # dans le thread principal (ex. certains contextes de test) :
        # le rechargement à chaud reste possible via /admin/reload et
        # la revérification périodique automatique (retention.py),
        # seul le signal SIGHUP direct n'est pas disponible ici.
        pass

    _retention_task = asyncio.create_task(
        run_retention_loop(
            Config,
            state.file_storage,
            session_registry=state.session_registry,
            stop_event=_stop_event,
            progressive_cooldowns=state._all_cooldowns,
            on_temporary_expired=_on_temporary_expired,
            on_config_reloaded=state._apply_ratelimit_config,
        )
    )

    logger.info("server started")

    yield

    _stop_event.set()
    if _retention_task:
        await _retention_task


app = FastAPI(
    title="Anonymous", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
)
app.add_middleware(SecurityMiddleware)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, error: RequestValidationError):
    """Ne renvoie pas la saisie : elle peut contenir un mot de passe, ou une
    valeur (`Infinity`) impossible à réécrire en JSON."""
    detail = [{"loc": list(item["loc"]), "msg": item["msg"]} for item in error.errors()]
    return JSONResponse({"detail": detail}, status_code=422)
for _router in (sessions, admin, rooms, messages, mls, files, web, realtime):
    app.include_router(_router.router)
