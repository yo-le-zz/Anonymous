"""Page publique, statut, statistiques et politique."""

from __future__ import annotations

import time

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, PlainTextResponse

from anonymous import __version__
from anonymous.server import database, moderation, state
from anonymous.server.config import Config

router = APIRouter()


# ============================================================
# PAGE WEB PUBLIQUE, STATUT, STATISTIQUES, POLITIQUE DE MODÉRATION
# ============================================================
#
# Rien ici n'utilise de ressource externe (pas de CDN, pas de police
# Google, pas d'analytics) — tout est généré localement en HTML/CSS
# minimal. Voir docs/privacy.md : uniquement des agrégats, jamais
# d'identifiant individuel, d'IP, ou d'information système sensible.

def _escape(text: str) -> str:
    import html as html_module

    return html_module.escape(text)


async def _aggregate_stats() -> dict:
    async with state._sockets_lock:
        online = len(state._active_sockets)

    now = time.time()
    since_midnight = now - (now % 86400)

    return {
        "online": online,
        "rooms": database.count_rooms(),
        "messages_total": database.count_messages(),
        "messages_today": database.count_messages_since(since_midnight),
        "storage_bytes": database.total_storage_bytes(),
    }


def _format_retention() -> str:
    retention = Config["retention"]

    if not retention["enabled"] or retention["max_age_seconds"] <= 0:
        return "illimitée"

    seconds = retention["max_age_seconds"]

    if seconds % 86400 == 0:
        return f"{seconds // 86400} jour(s)"
    if seconds % 3600 == 0:
        return f"{seconds // 3600} heure(s)"
    return f"{seconds} secondes"


@router.get("/api/stats")
async def api_stats():
    stats = await _aggregate_stats()
    return {
        "online": stats["online"],
        "rooms": stats["rooms"],
        "messages": stats["messages_total"],
        "storage_bytes": stats["storage_bytes"],
    }


@router.get("/status", response_class=PlainTextResponse)
async def status_page():
    stats = await _aggregate_stats()
    uptime_seconds = int(time.time() - state._server_started_at)
    hours, remainder = divmod(uptime_seconds, 3600)
    minutes, _ = divmod(remainder, 60)
    storage_mb = stats["storage_bytes"] / (1024 * 1024)

    lines = [
        "Anonymous Server",
        "Status: OK",
        "",
        f"Version: {__version__}",
        "",
        f"Rooms: {stats['rooms']}",
        f"Online: {stats['online']}",
        f"Storage: {storage_mb:.0f} MB",
        "",
        f"Uptime: {hours}h {minutes}m",
    ]
    return "\n".join(lines)


@router.get("/policy")
def get_policy():
    """Politique de modération PUBLIQUE, destinée à être appliquée par
    les CLIENTS avant chiffrement (voir docs/crypto.md et
    docs/privacy.md) : quand `e2ee=true` (par défaut), le serveur ne
    peut structurellement pas vérifier son application. Ce n'est
    JAMAIS une garantie — un client modifié peut toujours l'ignorer."""

    moderation_config = Config["moderation"]
    enabled = moderation_config["banned_words_enabled"]

    return {
        "e2ee": Config["privacy"]["e2ee"],
        "banned_words_enabled": enabled,
        "banned_words": moderation.current_words() if enabled else [],
        "enforced_server_side": enabled and not Config["privacy"]["e2ee"],
        "note": (
            "Politique indicative pour un filtrage côté client avant chiffrement. "
            "Si e2ee=true, le serveur ne peut PAS vérifier son respect : "
            "un client modifié peut toujours l'ignorer."
        ),
    }


@router.get("/", response_class=HTMLResponse)
async def web_status_page():
    web_config = Config["web"]

    if not web_config["enabled"] or not web_config["public_page"]:
        return HTMLResponse("<!DOCTYPE html><html><body><p>Anonymous Server</p></body></html>")

    stats = await _aggregate_stats()

    sections = ["<p><strong>Status :</strong> Online</p>"]

    if web_config["show_online_count"]:
        sections.append(f"<p><strong>Utilisateurs en ligne :</strong> {stats['online']}</p>")

    if web_config["show_room_counts"] and Config["rooms"]["enabled"]:
        rows = "".join(
            f"<tr><td>{_escape(room['name'])}</td><td>{room['message_count']}</td>"
            f"<td>{'🔒' if room['has_password'] else ''}</td></tr>"
            for room in database.list_rooms()[:25]
        ) or "<tr><td colspan='3'><em>Aucun salon pour l'instant</em></td></tr>"
        sections.append(f"<h2>Salons</h2><table>{rows}</table>")

    if web_config["show_message_count"]:
        sections.append(f"<p><strong>Messages aujourd'hui :</strong> {stats['messages_today']}</p>")

    if web_config["show_storage_usage"]:
        max_bytes = Config["storage"]["max_storage_bytes"]
        sections.append(
            f"<p><strong>Stockage :</strong> {stats['storage_bytes'] / 1024 / 1024:.0f} Mo / "
            f"{max_bytes / 1024 / 1024:.0f} Mo</p>"
        )

    sections.append(f"<p><strong>Rétention :</strong> {_format_retention()}</p>")
    sections.append(
        f"<p><strong>Fichiers :</strong> {'activés' if Config['files']['enabled'] else 'désactivés'}</p>"
    )
    sections.append(
        f"<p><strong>Mot de passe serveur :</strong> "
        f"{'requis' if Config['auth']['enabled'] else 'non requis'}</p>"
    )

    server_name = _escape(web_config["server_name"])
    description = _escape(web_config["description"])
    body = "\n".join(sections)

    html_doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>{server_name}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 640px;
          margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; line-height: 1.5; }}
  h1 {{ font-size: 1.5rem; margin-bottom: 0.25rem; }}
  h2 {{ font-size: 1.1rem; margin-top: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 0.5rem 0; }}
  td {{ padding: 0.3rem 0.6rem; border-bottom: 1px solid #eee; }}
  footer {{ margin-top: 2.5rem; font-size: 0.8rem; color: #888; }}
</style>
</head>
<body>
<h1>{server_name}</h1>
<p>{description}</p>
{body}
<footer>Propulsé par Anonymous — chiffrement de bout en bout, aucun
tracking, aucune ressource externe, aucune identité stockée.</footer>
</body>
</html>"""

    return HTMLResponse(html_doc)
