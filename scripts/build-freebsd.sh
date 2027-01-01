#!/bin/sh
# FreeBSD : construit et teste la roue Python (noyau Rust compris) dans dist/.
# Paquets requis : rust cmake llvm python3 libffi pkgconf, plus pip et sqlite3
# pour la version de Python par défaut (voir release.yml).
set -eux
cd "$(dirname "$0")/.."

# bindgen a besoin de libclang, rangée dans un dossier propre à chaque version.
libclang="$(find /usr/local/llvm*/lib -name 'libclang.so*' 2>/dev/null | sort -V | tail -n 1)"
[ -n "$libclang" ] || { echo "libclang introuvable : installez llvm." >&2; exit 1; }
LIBCLANG_PATH="$(dirname "$libclang")"
export LIBCLANG_PATH

rustc --version
python3 --version
python3 -m venv /tmp/venv
. /tmp/venv/bin/activate

pip install maturin
maturin build --release --locked --out dist
pip install dist/*.whl pytest httpx hypothesis
python -m pytest -q tests/server tests/client/test_crypto.py
