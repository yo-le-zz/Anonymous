#!/bin/sh
# FreeBSD : construit et teste la roue Python (noyau Rust compris) dans dist/.
# Paquets requis : rust cmake llvm python311 py311-pip py311-sqlite3 libffi pkgconf
set -eux
cd "$(dirname "$0")/.."

# bindgen a besoin de libclang, rangée dans un dossier propre à chaque version.
libclang="$(find /usr/local/llvm*/lib -name 'libclang.so*' 2>/dev/null | sort -V | tail -n 1)"
[ -n "$libclang" ] || { echo "libclang introuvable : installez llvm." >&2; exit 1; }
LIBCLANG_PATH="$(dirname "$libclang")"
export LIBCLANG_PATH

rustc --version
python3.11 -m venv /tmp/venv
. /tmp/venv/bin/activate

pip install maturin
maturin build --release --locked --out dist
pip install dist/*.whl pytest httpx hypothesis
python -m pytest -q tests/server tests/client/test_crypto.py
