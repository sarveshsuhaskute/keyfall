"""Where KeyFall keeps its files.

runs/              traces and captured traffic. No keys, no plaintext.
.keyfall-secrets/  the lab vault: real keys and plaintext, needed only for the proof.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path


def home() -> Path:
    if env := os.environ.get("KEYFALL_HOME"):
        return Path(env).resolve()
    root = Path(__file__).resolve().parent.parent
    return root if (root / "pyproject.toml").exists() else Path.cwd()


def runs_dir() -> Path:
    d = home() / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def secrets_dir() -> Path:
    d = home() / ".keyfall-secrets"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def run_dir(run_id: str) -> Path:
    return runs_dir() / _safe(run_id)


def vault_dir(run_id: str) -> Path:
    return secrets_dir() / _safe(run_id)


def _safe(run_id: str) -> str:
    # Run IDs reach us from URLs, so refuse anything that could leave the folder.
    if not run_id or not all(c.isalnum() or c in "-_" for c in run_id):
        raise ValueError(f"bad run id: {run_id!r}")
    return run_id


def write_private(path: Path, data: str | bytes) -> None:
    """Write a file that only the owner can read, from the first byte on."""
    raw = data.encode() if isinstance(data, str) else data
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)


def clean(everything: bool = False) -> list[str]:
    """Delete the lab secrets (and with everything=True, the runs as well)."""
    gone = []
    for d in [home() / ".keyfall-secrets"] + ([home() / "runs"] if everything else []):
        if d.exists():
            shutil.rmtree(d)
            gone.append(str(d))
    return gone
