"""QR code en caractères « demi-blocs » : deux rangées par ligne de texte."""

from __future__ import annotations

import segno

# (module du haut sombre, module du bas sombre). Les modules CLAIRS sont
# dessinés en blanc : lisible sur un terminal à fond sombre.
_BLOCKS = {(False, False): "█", (False, True): "▀", (True, False): "▄", (True, True): " "}
_BORDER = 2


def render(text: str) -> list[str]:
    rows = [[bool(cell) for cell in row] for row in segno.make(text, error="m", micro=False).matrix_iter(border=_BORDER)]
    if len(rows) % 2:
        rows.append([False] * len(rows[0]))
    return ["".join(_BLOCKS[pair] for pair in zip(top, bottom)) for top, bottom in zip(rows[::2], rows[1::2])]
