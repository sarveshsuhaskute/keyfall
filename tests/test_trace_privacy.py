"""Traces must never hold raw keys or plaintext, in any common spelling."""

import base64
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keyfall import paths
from keyfall.proof import Vault
from keyfall.recorder import encodings

NAMES = ["chat_weak", "chat_forward", "chat_passphrase", "share_weak", "share_once", "ratchet", "age", "noise_xx", "chat_padded"]


@pytest.mark.parametrize("name", NAMES)
def test_no_raw_keys_or_plaintext_in_the_trace(runs, name):
    trace = (paths.run_dir(runs[name]) / "trace.sqlite").read_bytes()
    # The vault marks what each value is. Public parameters, such as a file title that is sent
    # in the open as associated data, and constants from the source code are not secrets.
    rows = [json.loads(line) for f in paths.vault_dir(runs[name]).glob("*.jsonl") for line in f.read_text().splitlines()]
    public = {r["hex"] for r in rows if r["kind"] in ("param", "const")}
    secrets = {r["hex"] for r in rows if r["kind"] in ("secret", "plain", "item")} - public
    checked = 0
    for v in map(bytes.fromhex, secrets):
        if len(v) < 6:
            continue
        checked += 1
        for form in (v, *(text for _, text in encodings(v))):
            assert form not in trace
    assert checked > 12


@pytest.mark.parametrize("name", ["chat_weak", "share_weak"])
def test_the_eavesdropper_sees_no_message_text_or_private_key(runs, name):
    vault = Vault(runs[name])
    capture = (paths.run_dir(runs[name]) / "capture.jsonl").read_text()
    raw = b"\n".join(base64.b64decode(line.split('"raw": "')[1].split('"')[0]) for line in capture.splitlines())
    for text in vault.items.values():
        assert text not in raw


def test_vault_is_owner_only(runs):
    root = paths.secrets_dir()
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    for f in root.rglob("*"):
        assert f.stat().st_mode & 0o077 == 0, f


def test_vault_is_git_ignored(tmp_path):
    root = Path(__file__).resolve().parent.parent
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text((root / ".gitignore").read_text())
    for p in (".keyfall-secrets/x/run.key", "runs/x/trace.sqlite"):
        assert subprocess.run(["git", "-C", str(tmp_path), "check-ignore", "-q", p]).returncode == 0


def test_clean_deletes_the_secrets(tmp_path):
    env = {**os.environ, "KEYFALL_HOME": str(tmp_path)}
    (tmp_path / ".keyfall-secrets" / "r").mkdir(parents=True)
    (tmp_path / ".keyfall-secrets" / "r" / "run.key").write_text("00")
    (tmp_path / "runs").mkdir()
    subprocess.run([sys.executable, "-m", "keyfall", "clean"], env=env, check=True, capture_output=True)
    assert not (tmp_path / ".keyfall-secrets").exists() and (tmp_path / "runs").exists()
