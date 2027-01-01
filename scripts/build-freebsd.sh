#!/bin/sh
# FreeBSD : construit et teste la roue Python (noyau Rust compris) dans dist/.
set -eu
cd "$(dirname "$0")/.."

pkg install -y rust cmake llvm python311 py311-pip py311-sqlite3
python3.11 -m venv /tmp/venv
. /tmp/venv/bin/activate
export LIBCLANG_PATH="$(llvm-config --libdir 2>/dev/null || echo /usr/local/llvm/lib)"

pip install maturin
maturin build --release --locked --out dist
pip install dist/*.whl pytest httpx hypothesis
python -m pytest -q tests/server tests/client/test_crypto.py
