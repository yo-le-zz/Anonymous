"""Les trois déclarations de version doivent rester identiques."""

import tomllib
from pathlib import Path

from anonymous import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_versions_are_synchronized():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    crate = tomllib.loads((ROOT / "rust" / "Cargo.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == crate["package"]["version"] == __version__
    for part in ("core", "host", "esp32s3"):
        manifest = tomllib.loads((ROOT / "firmware" / part / "Cargo.toml").read_text(encoding="utf-8"))
        assert manifest["package"]["version"] == __version__
