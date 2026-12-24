"""Proof by attack: build the attacker's folder, run it, and check what it got.

Three separate roles:
  make_bundle  decides what the attacker may have, and nothing more
  attacker.py  runs alone and decrypts
  check        compares the attacker's output with the true messages
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

from .engine import READABLE, SAFE, Analysis, analyze
from .graph import Graph
from .paths import run_dir, runs_dir, secrets_dir, vault_dir, write_private

ATTACKER = Path(__file__).with_name("attacker.py")
SANDBOX = "/usr/bin/sandbox-exec"


class Vault:
    """The real bytes of one run. Only the harness and the checker open this."""

    def __init__(self, run_id: str):
        self.values: dict[str, bytes] = {}
        self.plain: dict[str, bytes] = {}
        self.items: dict[str, bytes] = {}
        folder = vault_dir(run_id)
        if not (folder / "run.key").exists():
            raise FileNotFoundError("The lab secrets for this run were deleted (keyfall clean). Record it again.")
        for f in sorted(folder.glob("*.jsonl")):
            for line in f.read_text().splitlines():
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                where = self.plain if r["kind"] == "plain" else self.items if r["kind"] == "item" else self.values
                where[r["id"]] = bytes.fromhex(r["hex"])

    def node(self, n: str) -> bytes:
        if n.startswith("p:"):
            return self.plain[n[2:]]
        if n.startswith("i:"):
            return self.items[n[2:]]
        return self.values[n[2:]]


def make_bundle(g: Graph, a: Analysis, run_id: str, vault: Vault) -> Path:
    """Write the attacker's folder. It holds traffic, stolen secrets and public recipes only."""
    folder = vault_dir(run_id) / f"attack-{uuid.uuid4().hex[:8]}"
    folder.mkdir(mode=0o700)
    capture = run_dir(run_id) / "capture.jsonl"
    write_private(folder / "traffic.jsonl", capture.read_bytes() if capture.exists() else b"")

    def ref(r, public_ok: bool = True):
        """A recipe input: the bytes if they are public, or only a name if they are not."""
        if r is None:
            return None
        node = "v:" + r[0]
        if public_ok and node in g.public and not (len(r) > 2 and r[2]):
            return {"hex": vault.values[r[0]].hex()}
        return {"node": node}

    steps = []
    for e in g.edges:
        if e.opaque or (e.needs_broken and not a.broken):
            continue
        p = dict(e.params)
        if e.rule == "dh":
            p = {"priv": {"node": p["priv"]}, "pub": {"node": p["pub"]}}
        elif e.rule == "decapsulate":
            p = {"priv": {"node": p["priv"]}, "ct": {"node": p["ct"]}, "size": p["size"]}
        elif e.rule == "decrypt":
            p = {"alg": p["alg"], "pad": p["pad"], "key": ref(p["key"]), "ct": "v:" + e.output[2:],
                 "nonce": ref(p["nonce"]), "aad": ref(p["aad"])}
        else:
            for k in ("key", "ikm", "salt", "info"):
                if k in p:
                    p[k] = ref(p[k])
            if "ins" in p:
                p["ins"] = [ref(x) for x in p["ins"]]
            p.pop("label", None)
            p.pop("reason", None)
        steps.append({"rule": e.rule, "in": list(e.inputs), "out": e.output, "params": p})

    plan = {
        "steps": steps,
        "constants": [{"node": n, "hex": vault.node(n).hex()} for n in sorted(g.public) if n[2:] in vault.values],
        "traffic": [{"node": n, **{k: w[k] for k in ("msg", "path", "enc", "off", "len", "inner")}}
                    for n, w in g.traffic.items()],
        "ciphertexts": [{"node": p, "ct": d["ct"], "alg": d["alg"], "pad": d["pad"], "nonce": ref(d["nonce"]), "aad": ref(d["aad"])}
                        for p, d in g.decrypts.items()],
        "targets": [{"item": uid, "nodes": ["i:" + uid]} for uid in g.items],
    }
    write_private(folder / "plan.json", json.dumps(plan))
    write_private(folder / "stolen.json", json.dumps(
        [{"node": n, "hex": vault.node(n).hex()} for n in a.stolen]))
    if a.broken:
        # This stands in for a future computer that breaks X25519. The keys come from the lab.
        answers = {vault_pub.hex(): vault.node(priv).hex()
                   for pub, priv in g.x25519.items() if pub in g.traffic and priv.startswith("v:")
                   for vault_pub in [_public_bytes(vault.node(priv))]}
        write_private(folder / "oracle.json", json.dumps(answers))
    return folder


def _public_bytes(private: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def attacker_command(folder: Path, *extra: str) -> tuple[list[str], str]:
    """The command that starts the attacker, inside the macOS sandbox when it is available."""
    cmd = [sys.executable, "-I", "-B", str(ATTACKER), str(folder), *extra]
    if sys.platform == "darwin" and os.access(SANDBOX, os.X_OK):
        real = lambda p: str(Path(p).resolve()).replace("\\", "\\\\").replace('"', '\\"')  # noqa: E731
        profile = "\n".join([
            "(version 1)", "(allow default)", "(deny network*)", "(deny process-fork)", "(deny file-write*)",
            f'(deny file-read* (subpath "{real(secrets_dir())}"))',
            f'(deny file-read* (subpath "{real(runs_dir())}"))',
            f'(allow file-read* (subpath "{real(folder)}"))',
        ])
        wrapped = [SANDBOX, "-p", profile, *cmd]
        if _sandbox_works():
            return wrapped, "separate process + macOS sandbox + Python audit hook"
    return cmd, "separate process + Python audit hook"


_sandbox_ok: bool | None = None


def _sandbox_works() -> bool:
    # sandbox-exec cannot be nested, so it fails when KeyFall itself runs in a sandbox.
    global _sandbox_ok
    if _sandbox_ok is None:
        r = subprocess.run([SANDBOX, "-p", "(version 1)(allow default)", "/usr/bin/true"], capture_output=True)
        _sandbox_ok = r.returncode == 0
    return _sandbox_ok


def run_attacker(folder: Path, *extra: str) -> tuple[dict, str]:
    cmd, isolation = attacker_command(folder, *extra)
    # A clean environment: no run secret, no paths to the vault.
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd="/",
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "en_US.UTF-8"})
    if r.returncode != 0:
        raise RuntimeError(f"the attacker process failed: {r.stderr.strip()[-600:]}")
    return json.loads(r.stdout), isolation


def check(g: Graph, a: Analysis, result: dict, truth: dict[str, bytes]) -> dict:
    """Compare the prediction with what the attacker really read. Nothing is hidden.

    The attacker here only works on captured data. It never sends anything. So what an ACTIVE
    attacker would gain is a prediction that this check cannot confirm. Such rows are marked
    "unproved", and they are never counted as agreement.
    """
    listening = analyze(g, a.disaster, a.device, a.t).status if a.active else a.status
    rows, errors = [], []
    for item in sorted(g.items.values(), key=lambda i: i.t):
        predicted = a.status[item.uid]
        got = result["opened"].get("i:" + item.uid)
        opened = got is not None and bytes.fromhex(got) == truth[item.uid]
        problem, unproved = None, a.active and predicted != listening[item.uid]
        if got is not None and not opened:
            problem = f'"{item.name}": the attacker got bytes that differ from the true data.'
        elif predicted == READABLE and not opened and not unproved:
            problem = f'"{item.name}": predicted READABLE, but the attack could not read it.'
        elif predicted == SAFE and (opened or _guessed(result, item, truth[item.uid])):
            problem = f'"{item.name}": predicted NOT REACHABLE, but the attack read it.'
        if problem:
            errors.append("ENGINE ERROR: " + problem)
        rows.append({"uid": item.uid, "name": item.name, "kind": item.kind, "t": item.t, "predicted": predicted,
                     "opened": opened, "ok": problem is None, "unproved": unproved,
                     "text": _show(bytes.fromhex(got)) if opened else None})
    return {
        "ok": not errors, "errors": errors, "rows": rows,
        "opened": sum(r["opened"] for r in rows), "total": len(rows), "unproved": sum(r["unproved"] for r in rows),
        "keys_obtained": result["keys_obtained"], "brute_tries": result["brute_tries"],
        "brute_opened": result["brute_opened"], "step_failures": result["failures"],
    }


def _guessed(result: dict, item, text: bytes) -> bool:
    """AES-CBC and AES-CTR do not say whether a key was right, so the attacker hands in its guesses."""
    return any(text in bytes.fromhex(x) for p in item.plaintexts for x in result.get("guesses", {}).get(p, []))


def _show(raw: bytes, limit: int = 240) -> str:
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        return f"{len(raw)} bytes: {raw[:24].hex()}..."
    return text if len(text) <= limit else text[:limit] + "..."


def prove(g: Graph, a: Analysis, run_id: str) -> dict:
    """The whole proof for one analysis."""
    vault = Vault(run_id)
    folder = make_bundle(g, a, run_id, vault)
    started = time.perf_counter()
    try:
        result, isolation = run_attacker(folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    report = check(g, a, result, vault.items | {u: vault.plain[i.plaintexts[0][2:]]
                                                for u, i in g.items.items() if u.startswith("auto")})
    report["isolation"] = isolation
    report["seconds"] = round(time.perf_counter() - started, 3)
    report["simulated_break"] = a.broken
    return report
