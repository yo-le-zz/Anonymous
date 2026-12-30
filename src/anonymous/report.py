"""anonymous-report : récupère un rapport de bug d'une carte, par Wi-Fi ou câble.

    anonymous-report wifi http://192.168.71.1:8000 --token JETON
    anonymous-report cable /dev/ttyACM0            (COM3 sous Windows)

Le journal de la carte ne contient ni messages, ni clés, ni noms de salon.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import sys
import time
from pathlib import Path

import requests

from anonymous import __version__

# La console série affiche au démarrage le mot de passe Wi-Fi et le jeton :
# ils sont retirés avant écriture, pour pouvoir partager le rapport.
_SECRET = re.compile(r"(?i)(mot de passe|jeton|password|token)(\s*[:=]\s*)\S+")


def redact(text: str) -> str:
    return _SECRET.sub(r"\1\2<masqué>", text)


def from_wifi(url: str, token: str) -> str:
    response = requests.get(
        f"{url.rstrip('/')}/debug/report", headers={"X-Debug-Token": token}, timeout=10
    )
    response.raise_for_status()
    return json.dumps(response.json(), indent=2, ensure_ascii=False)


def from_cable(port: str, seconds: int, baud: int = 115200) -> str:
    try:
        import serial
    except ImportError:
        raise SystemExit("pyserial manque : uv sync --extra report") from None

    captured = bytearray()
    with serial.Serial(port, baud, timeout=0.5) as link:
        link.dtr, link.rts = False, True  # redémarrage de la carte
        time.sleep(0.1)
        link.rts = False
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            captured += link.read(4096)
    return captured.decode("utf-8", errors="replace")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="anonymous-report", description="Rapport de bug d'une carte.")
    parser.add_argument("-o", "--output", default="rapport-anonymous.txt")
    modes = parser.add_subparsers(dest="mode", required=True)
    wifi = modes.add_parser("wifi")
    wifi.add_argument("url")
    wifi.add_argument("--token", required=True)
    cable = modes.add_parser("cable")
    cable.add_argument("port")
    cable.add_argument("--seconds", type=int, default=30, help="durée de capture après redémarrage")
    args = parser.parse_args(argv)

    try:
        if args.mode == "wifi":
            body = from_wifi(args.url, args.token)
        else:
            print(f"Capture pendant {args.seconds} s : reproduisez le problème.")
            body = from_cable(args.port, args.seconds)
    except (OSError, requests.RequestException, ValueError) as error:
        sys.exit(f"Rapport impossible : {error}")

    header = f"Anonymous {__version__} | {platform.system()} {platform.machine()} | mode {args.mode}\n\n"
    Path(args.output).write_text(header + redact(body) + "\n", encoding="utf-8")
    print(f"Rapport écrit : {args.output}. Relisez-le avant de le partager.")


if __name__ == "__main__":
    main()
