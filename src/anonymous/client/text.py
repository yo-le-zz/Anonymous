"""Neutralisation des textes venant des pairs ou du serveur avant affichage."""

from __future__ import annotations

import unicodedata
from pathlib import PurePosixPath, PureWindowsPath

_KEPT_FORMAT = {"\u200d"}  # liaison utilisée par les emoji composés
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"{p}{n}" for p in ("COM", "LPT") for n in range(1, 10))}


def clean(value: object) -> str:
    """Retire séquences de contrôle et marques bidirectionnelles."""
    text = str(value).replace("\n", " ").replace("\t", " ")
    return "".join(c for c in text if c in _KEPT_FORMAT or unicodedata.category(c)[0] != "C")


def safe_filename(name: str) -> str:
    """Réduit un nom choisi par un pair à un simple nom de fichier."""
    base = PurePosixPath(PureWindowsPath(clean(name)).name).name
    base = "".join("_" if c in '<>:"|?*' else c for c in base).strip(" .")
    if not base:
        return "fichier"
    if base.split(".")[0].upper() in _RESERVED:
        base = f"_{base}"
    stem, dot, suffix = base.rpartition(".")
    if len(base.encode()) > 200:
        base = (stem or suffix)[:40] + (dot + suffix[:10] if stem else "")
    return base
