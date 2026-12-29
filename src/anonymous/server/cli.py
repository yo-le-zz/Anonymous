"""Ligne de commande du serveur."""

from __future__ import annotations

import os
import sys

from anonymous import __version__


def _load() -> None:
    """Imports différés : `--config` doit être lu avant la configuration."""
    global Config, FileStorage, auth, config_module, database, run_retention_once
    from anonymous.server import auth, database
    from anonymous.server import config as config_module
    from anonymous.server.config import Config
    from anonymous.server.retention import run_retention_once
    from anonymous.server.storage import FileStorage

    database.configure(Config["storage"]["database"])


# ============================================================
# DÉMARRAGE
# ============================================================

def _pidfile_path() -> str:
    storage_dir = os.path.dirname(os.path.abspath(Config["storage"]["database"])) or "."
    return os.path.join(storage_dir, "anonymous-server.pid")


def _cli_hash_password() -> None:
    import getpass

    password = getpass.getpass("Mot de passe du serveur : ")
    confirm = getpass.getpass("Confirmez : ")

    if password != confirm:
        print("Les mots de passe ne correspondent pas.")
        sys.exit(1)

    print()
    print("Ajoutez ceci à server.toml :")
    print()
    print("[auth]")
    print("enabled = true")
    print(f'password_hash = "{auth.hash_password(password)}"')


def _cli_hash_admin_password() -> None:
    import getpass

    password = getpass.getpass("Mot de passe administrateur : ")
    confirm = getpass.getpass("Confirmez : ")

    if password != confirm:
        print("Les mots de passe ne correspondent pas.")
        sys.exit(1)

    print()
    print("Ajoutez ceci à server.toml :")
    print()
    print("[admin]")
    print(f'password_hash = "{auth.hash_password(password)}"')
    print()
    print("Sans cette ligne, l'administration réseau est désactivée.")


def _cli_check_config() -> None:
    if config_module._load_error is not None:
        print(f"Configuration INVALIDE ({config_module._config_file_path}) :")
        print(f"  {config_module._load_error}")
        sys.exit(1)

    path = config_module._config_file_path
    print(f"Configuration valide : {path if path else '(valeurs par défaut, aucun fichier trouvé)'}")
    sys.exit(0)


def _cli_stats() -> None:
    if config_module._load_error is not None:
        print(f"Configuration invalide, impossible de lire les statistiques : {config_module._load_error}")
        sys.exit(1)

    database.init_database()

    print(f"Version         : {__version__}")
    print(f"Base de données : {Config['storage']['database']}")
    print(f"Salons          : {database.count_rooms()}")
    print(f"Messages        : {database.count_messages()}")
    print(f"Stockage        : {database.total_storage_bytes() / 1024 / 1024:.1f} Mo")


def _cli_cleanup() -> None:
    if config_module._load_error is not None:
        print(f"Configuration invalide, aucun nettoyage effectué : {config_module._load_error}")
        sys.exit(1)

    database.init_database()
    storage = FileStorage(
        Config["storage"]["files"], Config["files"]["max_file_size"], Config["storage"]["max_storage_bytes"]
    )
    run_retention_once(Config["retention"], Config["messages"], storage)
    print("Passage de rétention effectué.")


def _cli_reload_signal() -> None:
    import signal

    path = _pidfile_path()

    if not os.path.exists(path):
        print(f"Aucun fichier PID trouvé ({path}) — le serveur tourne-t-il ?")
        print("Alternative : sudo systemctl reload anonymous-server")
        sys.exit(1)

    try:
        pid = int(open(path).read().strip())
        os.kill(pid, signal.SIGHUP)
        print(f"Signal de rechargement envoyé au processus {pid}.")
    except AttributeError:
        print("Le rechargement par signal n'est pas disponible sur cette plateforme (Windows).")
        print("Redémarrez le service pour appliquer la nouvelle configuration.")
        sys.exit(1)
    except (ValueError, OSError) as error:
        print(f"Impossible d'envoyer le signal : {error}")
        sys.exit(1)


def _cli_config_wizard() -> None:
    from anonymous.server import config_wizard

    path = config_module._config_file_path
    output_path = str(path) if path else "server.toml"

    base_config = Config if config_module._load_error is None else config_module.DEFAULTS

    print(f"Assistant de configuration — écrira dans : {output_path}")
    print("(appuyez sur une touche pour continuer, Ctrl+C pour annuler)")

    try:
        config_wizard.run_wizard(base_config, output_path)
    except KeyboardInterrupt:
        print("Annulé.")


def _run_server() -> None:
    import uvicorn

    from anonymous import _core
    from anonymous.server.app import app

    if config_module._load_error is not None:
        print(f"Configuration invalide, démarrage annulé : {config_module._load_error}", file=sys.stderr)
        print("Utilisez 'anonymous-server check-config' pour plus de détails.", file=sys.stderr)
        sys.exit(1)

    try:
        with open(_pidfile_path(), "w") as handle:
            handle.write(str(os.getpid()))
    except OSError:
        pass  # non bloquant : seul `anonymous-server reload` en a besoin

    _core.harden_process()
    access_log = Config["logging"]["access_logs"]

    try:
        uvicorn.run(
            app,
            host=Config["server"]["host"],
            port=Config["server"]["port"],
            access_log=access_log,
            ws_max_size=4096,
            limit_concurrency=512,
            timeout_keep_alive=15,
            log_level="info",
        )
    finally:
        try:
            os.remove(_pidfile_path())
        except OSError:
            pass


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        prog="anonymous-server",
        description="Serveur relais chiffré Anonymous — sans identité applicative.",
    )
    parser.add_argument(
        "--version", "-V", action="version", version=f"anonymous-server {__version__}"
    )
    parser.add_argument(
        "--config", "-c", metavar="PATH",
        help="Chemin vers server.toml (déjà pris en compte si passé avant les autres options).",
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("hash-password", help="Génère le hash Argon2id du mot de passe serveur.")
    subparsers.add_parser(
        "generate-admin-password-hash", help="Génère le hash Argon2id du mot de passe administrateur."
    )
    subparsers.add_parser("check-config", help="Valide server.toml et quitte sans démarrer le serveur.")
    subparsers.add_parser("stats", help="Affiche les statistiques agrégées et quitte.")
    subparsers.add_parser("cleanup", help="Exécute un passage de rétention immédiat et quitte.")
    subparsers.add_parser("reload", help="Envoie un signal de rechargement au serveur déjà lancé.")
    subparsers.add_parser("config", help="Assistant de configuration interactif (TUI).")

    args = parser.parse_args()
    if args.config:
        os.environ["ANONYMOUS_SERVER_CONFIG"] = args.config
    _load()

    dispatch = {
        "hash-password": _cli_hash_password,
        "generate-admin-password-hash": _cli_hash_admin_password,
        "check-config": _cli_check_config,
        "stats": _cli_stats,
        "cleanup": _cli_cleanup,
        "reload": _cli_reload_signal,
        "config": _cli_config_wizard,
    }

    dispatch.get(args.command, _run_server)()


if __name__ == "__main__":
    main()
