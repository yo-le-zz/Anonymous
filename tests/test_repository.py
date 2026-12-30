"""Aucune source ne doit être écartée par .gitignore (cause du build 3.0.1 cassé)."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ["src", "rust", "firmware", "packaging", "scripts", "tests", "docs", ".github", "examples"]
GENERATED = ("__pycache__", "/target/", ".embuild", ".so", ".pyd")


def test_no_source_file_is_git_ignored():
    if not shutil.which("git") or not (ROOT / ".git").exists():
        pytest.skip("pas un dépôt git")
    ignored = subprocess.run(
        ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "--", *SOURCES],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert [name for name in ignored if not any(part in f"/{name}" for part in GENERATED)] == []
