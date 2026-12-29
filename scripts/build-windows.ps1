# Construit les exécutables Windows (à lancer sur Windows, avec uv et Rust installés).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Invoke-Checked { param([scriptblock]$Command) & $Command; if ($LASTEXITCODE -ne 0) { throw "Échec : $Command" } }

Invoke-Checked { uv sync --group dev --no-editable --reinstall-package anonymous }

Invoke-Checked {
    uv run --no-sync python -m nuitka --onefile --assume-yes-for-downloads `
        --include-module=anonymous._core --include-module=websockets.asyncio.client --include-package=segno --include-module=socks --include-package=python_socks `
        --nofollow-import-to=anonymous.server --output-dir=dist --output-filename=anonymous.exe scripts/entry_client.py
}
Invoke-Checked {
    uv run --no-sync python -m nuitka --onefile --assume-yes-for-downloads `
        --include-module=anonymous._core --include-package=uvicorn --include-package=websockets `
        --nofollow-import-to=anonymous.client --output-dir=dist --output-filename=anonymous-server.exe scripts/entry_server.py
}
