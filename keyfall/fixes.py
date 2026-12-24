"""Finds the smallest fix: try each fix, then pairs, then sets of three.

For every set the same script is recorded again with new random keys, the exposure is
computed again and the proof attack is repeated. Nothing is estimated.
"""

from __future__ import annotations

import itertools
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from . import runner
from .engine import DISASTERS, READABLE, SAFE, analyze, summary, time_after_step
from .proof import prove

# What counts as a crypto operation when we compare costs.
CRYPTO_OPS = {"random", "keypair", "dh", "hkdf", "hkdf_extract", "hkdf_expand", "scrypt", "hmac", "hash",
              "seal", "open", "sign", "verify"}

HYBRID_ADVICE = (
    "Advice, not tested for this app: use a hybrid key exchange. Run X25519 and a post-quantum method such as "
    "ML-KEM-768 side by side and feed both secrets into one HKDF. An attacker must then break both. "
    "Traffic captured before the change stays exposed, because it was only protected by X25519."
)


ACTIVE_ADVICE = (
    "The fix search is tested only against an attacker who listens. Against one who also sends messages with a stolen "
    "signing key, new keys do not help, because the attacker can sign new keys too. Report the theft, remove the stolen "
    "device so that everyone else changes the shared key, and give the owner a new signing key that the others check in person."
)


def cost_of(run_id: str) -> dict:
    trace, _ = runner.load(run_id)
    return {"messages": len(trace.traffic), "bytes": sum(m["size"] for m in trace.traffic),
            "crypto_ops": sum(o["op"] in CRYPTO_OPS for o in trace.ops)}


def evaluate(run_id: str, disaster: str, device: str | None, step: int) -> dict:
    """Exposure and proof for one run."""
    _, g = runner.load(run_id)
    a = analyze(g, disaster, device, time_after_step(g, step))
    s = summary(g, a, with_paths=False)
    proof = prove(g, a, run_id)
    return {
        "run_id": run_id, "past": s["past"], "future": s["future"], "healing": s["healing"],
        "exposed": s["all"]["readable"] + s["all"]["unknown"], "total": s["all"]["total"],
        "items": [{k: i[k] for k in ("uid", "name", "kind", "status", "when", "device")} for i in s["items"]],
        "impersonation": [i["device"] for i in s["impersonation"]],
        "proof_ok": proof["ok"], "proof_errors": proof["errors"], "proof_opened": proof["opened"],
        "cost": cost_of(run_id),
    }


def find_smallest_fix(run_id: str, disaster: str, device: str | None, step: int,
                      progress: Callable[[int, int, str], None] = lambda *a: None, max_size: int = 3) -> dict:
    """Try every set of up to `max_size` fixes on top of the weak app."""
    trace, _ = runner.load(run_id)
    app_id, scenario = trace.meta.get("app"), trace.meta.get("scenario")
    if not app_id:
        raise ValueError("This run did not come from an app with declared fixes, so there is nothing to try.")
    app = runner.apps()[app_id]
    names = {f["id"]: f["name"] for f in app["fixes"]}
    if not names:
        raise ValueError("This app declares no fixes, so there is nothing to try.")
    already = set(trace.meta.get("fixes", []))
    left = [f for f in names if f not in already]
    sets = [c for n in range(1, max_size + 1) for c in itertools.combinations(left, n)]
    total, done = len(sets) + 1, 0
    progress(0, total, "Checking the app as it is")
    before = evaluate(run_id, disaster, device, step)

    def attempt(extra: tuple[str, ...]) -> dict:
        nonlocal done
        fixed = runner.cached_scenario(app_id, scenario, already | set(extra))
        out = {"fixes": list(extra), "names": [names[f] for f in extra], **evaluate(fixed, disaster, device, step)}
        done += 1
        progress(done + 1, total, " + ".join(out["names"]))
        return out

    # Each attempt starts several processes, so keep the number of parallel attempts modest.
    with ThreadPoolExecutor(max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
        tried = list(pool.map(attempt, sets))

    for t in tried:
        t["extra"] = {k: t["cost"][k] - before["cost"][k] for k in t["cost"]}
        t["removed"] = before["exposed"] - t["exposed"]
    # Most exposure removed first, then the fewest fixes, then the fewest extra bytes.
    tried.sort(key=lambda t: (t["exposed"], len(t["fixes"]), t["extra"]["bytes"], t["fixes"]))
    best = tried[0] if tried and tried[0]["removed"] > 0 else None

    left_open = [i["name"] for i in (best or before)["items"] if i["status"] == READABLE]
    past_left = [i["name"] for i in (best or before)["items"] if i["status"] != SAFE and i["when"] == "past"]
    notes = []
    if best is None:
        if before["exposed"] == 0:
            message = "Nothing is exposed here, so no fix is needed."
        else:
            message = "None of the available fixes reduces the exposure in this disaster."
    else:
        message = (f"{' + '.join(best['names'])}: exposed items go from {before['exposed']} to {best['exposed']} "
                   f"of {best['total']}.")
        notes.append("A fix only protects runs made after it is installed. Everything the attacker could "
                     "already read stays exposed.")
    if past_left:
        why = {"removed_member": "The member received these legitimately before leaving. No key change can take that back.",
               "stolen_device": "The attacker reads these from what the phone still held.",
               }.get(disaster, "These were sent before the disaster and the attacker has the traffic.")
        notes.append(f"{len(past_left)} past item(s) stay readable even with the best fix. {why}")
    if disaster == "broken_x25519":
        if (best or before)["exposed"]:
            notes.append(HYBRID_ADVICE)
        else:
            notes.append("This was tested against the lab's simulated break of X25519. Traffic captured before the change "
                         "stays exposed, because it was only protected by X25519.")
    errors = [f"{' + '.join(t['names'])}: {e}" for t in tried for e in t["proof_errors"]] + before["proof_errors"]
    return {"app": app_id, "scenario": scenario, "disaster": disaster, "disaster_name": DISASTERS[disaster],
            "device": device, "step": step, "before": before, "best": best, "tried": tried, "message": message,
            "still_exposed": left_open, "notes": notes, "engine_errors": errors}
