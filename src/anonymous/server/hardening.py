"""Limite de taille des requêtes et en-têtes de sécurité (middleware ASGI)."""

from __future__ import annotations

from starlette.responses import JSONResponse

from anonymous.server.config import Config

_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
]
_JSON_OVERHEAD = 16 * 1024  # signature hybride, clés et champs JSON


class _TooLarge(Exception):
    pass


async def _reject(scope, receive, send):
    response = JSONResponse({"detail": "requête trop volumineuse."}, status_code=413)
    await response(scope, receive, send)


class SecurityMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        limit = Config["messages"]["max_size"] + _JSON_OVERHEAD
        if scope["path"] == "/files":
            limit = Config["files"]["max_file_size"]
        elif scope["path"].startswith("/mls/"):
            limit = 1024 * 1024
        elif scope["path"].startswith("/uploads/"):
            limit = 4 * 1024 * 1024
        received = 0

        async def secured_send(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *_HEADERS]
            await send(message)

        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            return await _reject(scope, receive, secured_send)

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise _TooLarge
            return message

        try:
            await self.app(scope, limited_receive, secured_send)
        except _TooLarge:
            await _reject(scope, receive, secured_send)
