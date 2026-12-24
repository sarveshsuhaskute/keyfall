"""Starts apps under the recorder and loads finished runs."""

from __future__ import annotations

import functools
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from .graph import Graph, Trace, build
from .ingest import ingest
from .paths import home, run_dir, runs_dir, vault_dir, write_private

ROOT = Path(__file__).resolve().parent.parent


def record(command: list[str], meta: dict | None = None, quiet: bool = False, cwd: Path | None = None,
           relay: tuple[int, int] | None = None, timeout: float | None = None) -> str:
    """Run a command under the recorder. Returns the run ID."""
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    rdir, vdir = run_dir(run_id), vault_dir(run_id)
    (rdir / "trace").mkdir(parents=True)
    vdir.mkdir(mode=0o700, parents=True)
    write_private(vdir / "run.key", secrets.token_hex(32))
    if command[0] in ("python", "python3"):
        command = [sys.executable, *command[1:]]  # the Python that has KeyFall installed

    boot = str(Path(__file__).parent / "boot")
    env = dict(os.environ)
    env.update({
        "KEYFALL_RUN": str(rdir), "KEYFALL_VAULT": str(vdir), "KEYFALL_ROOT": str(ROOT),
        "KEYFALL_CAPTURE": str(rdir / "capture.jsonl"), "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": os.pathsep.join(x for x in (boot, env.get("PYTHONPATH", "")) if x),
    })
    relay_proc = None
    if relay:
        relay_proc = subprocess.Popen([sys.executable, "-m", "keyfall.relay", "--listen", str(relay[0]), "--target",
                                       str(relay[1]), "--out", str(rdir / "capture.jsonl"), "--wire", str(rdir / "wire.jsonl")], cwd=ROOT,
                                      stdout=subprocess.DEVNULL)
    started = time.perf_counter()
    try:
        done = subprocess.run(command, env=env, cwd=cwd, timeout=timeout, text=True,
                              stdout=subprocess.PIPE if quiet else None, stderr=subprocess.PIPE if quiet else None)
    finally:
        if relay_proc:
            relay_proc.terminate()
    seconds = time.perf_counter() - started
    info = {"run_id": run_id, "created": time.time(), "seconds": round(seconds, 3), "exit_code": done.returncode,
            "command": " ".join(command), **(meta or {})}
    ingest(run_id, info)
    if done.returncode != 0:
        raise RuntimeError(f"the app stopped with exit code {done.returncode}. "
                           + ((done.stderr or "").strip()[-800:] if quiet else "See its output above."))
    return run_id


@functools.lru_cache(maxsize=64)
def load(run_id: str) -> tuple[Trace, Graph]:
    path = run_dir(run_id) / "trace.sqlite"
    if not path.exists():
        raise FileNotFoundError(f"there is no run called {run_id}")
    trace = Trace.load(path)
    return trace, build(trace)


def list_runs() -> list[dict]:
    import sqlite3

    out = []
    for d in sorted(runs_dir().iterdir(), reverse=True):
        if not (d / "trace.sqlite").exists():
            continue
        db = sqlite3.connect(f"file:{d / 'trace.sqlite'}?mode=ro", uri=True)
        try:
            meta = {k: json.loads(v) for k, v in db.execute("SELECT key,value FROM meta")}
        finally:
            db.close()
        meta["has_secrets"] = (home() / ".keyfall-secrets" / d.name / "run.key").exists()
        out.append(meta)
    return out


def with_padding(run_id: str) -> str:
    """The same script and fixes again, with every network fix switched on."""
    trace, _ = load(run_id)
    app = apps().get(trace.meta.get("app"), {})
    extra = [f["id"] for f in app.get("network_fixes", [])]
    if not extra:
        raise ValueError("This app has no padding option to try.")
    return cached_scenario(app["id"], trace.meta["scenario"], {*trace.meta.get("fixes", []), *extra})


def forget_trials() -> int:
    """Delete the runs that the fix search and the evaluation made, with their secrets."""
    trials = [r["run_id"] for r in list_runs() if r.get("trial")]
    for run_id in trials:
        shutil.rmtree(run_dir(run_id), ignore_errors=True)
        shutil.rmtree(vault_dir(run_id), ignore_errors=True)
    return len(trials)


# ---- apps that come with a manifest ---------------------------------------------------------


def apps() -> dict[str, dict]:
    """Every app.json under labs/ (or $KEYFALL_APPS). KeyFall knows apps only through these."""
    base = Path(os.environ.get("KEYFALL_APPS", ROOT / "labs"))
    found = {}
    for f in sorted(base.glob("*/app.json")):
        app = json.loads(f.read_text())
        found[app["id"]] = app
    # Apps with fixes to try come first, so the demo opens on one of them.
    return dict(sorted(found.items(), key=lambda x: (not x[1]["fixes"], x[0])))


def options_for(app: dict, fixes: list[str]) -> dict:
    """The app's weak defaults with the chosen fixes switched on."""
    options = dict(app["weak_options"])
    by_id = {f["id"]: f for f in app["fixes"] + app.get("network_fixes", [])}
    for f in fixes:
        if f not in by_id:
            raise ValueError(f"{app['id']} has no fix called {f}")
        options.update(by_id[f]["options"])
    return options


def run_scenario(app_id: str, scenario: str, fixes: list[str] | tuple = (), trial: bool = False) -> str:
    """Record one scripted scenario. Keys are random every time; the script is always the same.

    trial marks a run made by the fix search, which the dashboard leaves out of its list.
    """
    app = apps().get(app_id)
    if app is None:
        raise ValueError(f"unknown app: {app_id}")
    if scenario not in {s["id"] for s in app["scenarios"]}:
        raise ValueError(f"{app_id} has no scenario called {scenario}")
    fixes = sorted(fixes)
    fill = {"{python}": sys.executable, "{scenario}": scenario, "{options}": json.dumps(options_for(app, fixes))}
    command = [fill.get(part, part) for part in app["command"]]
    return record(command, {"app": app_id, "scenario": scenario, "fixes": fixes, "trial": trial}, quiet=True, cwd=ROOT, timeout=120)


@functools.lru_cache(maxsize=256)
def _cached_run(app_id: str, scenario: str, fixes: tuple[str, ...]) -> str:
    return run_scenario(app_id, scenario, fixes, trial=True)


def cached_scenario(app_id: str, scenario: str, fixes) -> str:
    """Like run_scenario, but reuses a run from this session with the same script and fixes."""
    key = (app_id, scenario, tuple(sorted(fixes)))
    run_id = _cached_run(*key)
    if not (vault_dir(run_id) / "run.key").exists():  # cleaned in the meantime
        _cached_run.cache_clear()
        run_id = _cached_run(*key)
    return run_id
