"""Measures KeyFall and writes raw results, tables and charts to evaluation/results/.

  1. Tiny protocols    truth = answers worked out by hand
  2. Random graphs     truth = the separate brute-force solver
  3. Demo apps         truth = what the attacker process really decrypted
  4. Broken engines    does the attack notice when the engine is wrong on purpose?
  5. External linter   what does Bandit, a widely used Python security linter, say about the same apps?
  6. Cost              recording overhead, analysis time, graph size

Every number in the tables comes from the raw CSV and JSON files written in the same run.
Timing runs last and alone, so that other work on the computer does not disturb it.
"""

from __future__ import annotations

import csv
import itertools
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

from evaluation.faults import FAULTS, disagrees, faulty_verdicts
from evaluation.random_protocols import make_spec, to_trace
from evaluation.solver import verdicts
from evaluation.tiny_protocols import PROTOCOLS
from keyfall import runner
from keyfall.baselines import rule_checker
from keyfall.engine import READABLE, SAFE, UNKNOWN, analyze, steps_of, time_after_step
from keyfall.graph import build
from keyfall.paths import run_dir
from keyfall.proof import Vault, prove
from keyfall.traffic import analyse_traffic
from keyfall.view import devices_in_order

OUT = Path(__file__).parent / "results"
TOOLS = ["KeyFall", "Time ignored", "Rule checker"]
WORKERS = max(2, min(8, (os.cpu_count() or 4) - 2))
LETTER = {"R": READABLE, ".": SAFE, "?": UNKNOWN}


def save(name: str, rows: list[dict]) -> None:
    with open(OUT / f"{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, rows[0].keys(), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


# ---- 1. tiny protocols -----------------------------------------------------------------------


def tiny_one(name: str) -> tuple[list[dict], list[dict]]:
    p = PROTOCOLS[name]
    run = runner.record([sys.executable, "-m", "evaluation.tiny_protocols", name], {"trial": True}, quiet=True,
                        cwd=runner.ROOT)
    trace, g = runner.load(run)
    t = time_after_step(g, p.step)
    a = analyze(g, p.disaster, p.device, t, active=p.active)
    timeless = analyze(g, p.disaster, p.device, t, ignore_time=True, active=p.active)
    rules = rule_checker(trace, g)[1]
    proof = {r["uid"]: r for r in prove(g, a, run)["rows"]}
    items = sorted(g.items.values(), key=lambda i: i.t)
    faults = []
    if not p.active:  # active cases have no real attack to compare with
        for f in FAULTS:
            said = faulty_verdicts(g, f, [(p.disaster, p.device, t)])[0]
            faults.append({"fault": f, "attack": sum(disagrees(said[i.uid], proof[i.uid]["opened"]) for i in items),
                           "answers": sum(said[i.uid] != LETTER[p.expect[n]] for n, i in enumerate(items))})
    return ([{"case": name, "item": i.name, "truth": LETTER[p.expect[n]], "KeyFall": a.status[i.uid],
             "Time ignored": timeless.status[i.uid], "Rule checker": rules[i.uid],
             "attack_read_it": proof[i.uid]["opened"], "proof_agrees": proof[i.uid]["ok"],
             "prediction_only": proof[i.uid]["unproved"],
             "healing_expected": p.healing, "healing_found": a.healing["state"]} for n, i in enumerate(items)], faults)


# ---- 2. random graphs -----------------------------------------------------------------------------


def random_block(seeds: range) -> list[dict]:
    rows = []
    for seed in seeds:
        rnd = random.Random(seed)
        spec = make_spec(rnd.randint, rnd.choice([12, 25, 40, 80]))
        trace = to_trace(spec)
        g, q, truth = build(trace), spec["question"], verdicts(spec)
        a = analyze(g, q["disaster"], q["device"], q["t"])
        timeless = analyze(g, q["disaster"], q["device"], q["t"], ignore_time=True)
        rules = rule_checker(trace, g)[1]
        rows += [{"case": seed, "item": k, "truth": v, "KeyFall": a.status[k], "Time ignored": timeless.status[k],
                  "Rule checker": rules[k]} for k, v in truth.items()]
    return rows


# ---- 3. demo apps -------------------------------------------------------------------------------------


def demo_one(job: tuple) -> tuple[list[dict], dict, list[dict]]:
    """One app, one scenario, one set of fixes: every device, every disaster, three moments."""
    app, scenario, fixes = job
    run = runner.run_scenario(app, scenario, fixes, trial=True)
    trace, g = runner.load(run)
    rules = rule_checker(trace, g)[1]
    last = len(steps_of(g)) - 1
    questions = []
    for step in (last // 4, last // 2, 3 * last // 4):
        questions.append(("broken_x25519", None, step))
        for d in devices_in_order(g):
            if d["role"] == "server":
                questions.append(("leaked_server", d["name"], step))
            else:
                questions += [("stolen_device", d["name"], step), ("removed_member", d["name"], step)]
    rows, asked, opened = [], [], []
    for disaster, device, step in questions:
        t = time_after_step(g, step)
        asked.append((disaster, device, t))
        a = analyze(g, disaster, device, t)
        timeless = analyze(g, disaster, device, t, ignore_time=True)
        proof = prove(g, a, run)
        opened.append({r["uid"]: r["opened"] for r in proof["rows"]})
        for r in proof["rows"]:
            rows.append({
                "case": f"{app}/{scenario}/{'+'.join(fixes) or 'weak'}/{disaster}/{device}/{step}", "app": app,
                "disaster": disaster, "item": r["name"], "truth": READABLE if r["opened"] else SAFE,
                "KeyFall": a.status[r["uid"]], "Time ignored": timeless.status[r["uid"]],
                "Rule checker": rules[r["uid"]], "proof_agrees": r["ok"]})
    size = {"app": app, "scenario": scenario, "fixes": "+".join(fixes) or "weak", "recorded_steps": len(trace.ops),
            "nodes": len(g.nodes), "edges": len(g.edges), "messages": len(trace.traffic)}
    faults = [{"fault": f, "answers": 0, "attack": sum(
        disagrees(s, was[u]) for said, was in zip(faulty_verdicts(g, f, asked), opened) for u, s in said.items())}
        for f in FAULTS]
    return rows, size, faults


# Bandit's tests about ciphers, hashes, key sizes, randomness, TLS and crypto libraries.
CRYPTO_TESTS = {"B303", "B304", "B305", "B311", "B323", "B324", "B413", "B415", "B501", "B502", "B503", "B504", "B505"}


def linter() -> list[dict]:
    """Bandit looks at source code. It knows many Python risks, including weak ciphers and hashes."""
    rows = []
    for app in ("lockchat", "lockshare"):
        done = subprocess.run([sys.executable, "-m", "bandit", "-q", "-r", str(runner.ROOT / "labs" / app), "-f", "json"],
                              capture_output=True, text=True)
        found = json.loads(done.stdout)["results"]
        # Bandit's tests for ciphers, hashes, keys, randomness and crypto imports.
        crypto = [r for r in found if r["test_id"] in CRYPTO_TESTS]
        rows.append({"app": app, "all_findings": len(found), "crypto_findings": len(crypto),
                     "tests": " ".join(sorted({r["test_id"] for r in found}))})
    return rows


def network_facts() -> list[dict]:
    """What a listener without keys learns, for the demo apps with and without padding."""
    rows = []
    for app, scenario, fixes in (("lockchat", "group_life", ()), ("lockchat", "group_life", ("pad_messages",)),
                                 ("lockshare", "project_folder", ()), ("noise", "readings", ()),
                                 ("ratchet", "two_friends", ()), ("agefiles", "three_files", ())):
        run = runner.run_scenario(app, scenario, fixes, trial=True)
        n = analyse_traffic(runner.load(run)[1], run_dir(run), Vault(run).items)
        w = n["wire"]
        rows.append({"app": app + (" + padding" if fixes else ""), "tls": w["version"], "key_exchange": w["group"],
                     "app_data_searched": w["searched"], "visible_on_wire": w["found"], "items": w["of"],
                     "sizes_learned_on_wire": w["sizes_learned"], "messages": n["messages"],
                     "exact_length_at_server": n["length_known"], "different_sizes": n["size_classes"],
                     "app_bytes": n["app_bytes"], "wire_bytes": w["bytes"]})
    return rows


# ---- 4. cost ----------------------------------------------------------------------------------------------

MICRO = """
import json, os, statistics, sys, time
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
k, text = AESGCM.generate_key(256), b"x" * 200
a, peer, s = X25519PrivateKey.generate(), X25519PrivateKey.generate().public_key(), Ed25519PrivateKey.generate()
def mac():
    h = hmac.HMAC(k, hashes.SHA256()); h.update(b"label"); h.finalize()
def sha():
    h = hashes.Hash(hashes.SHA256()); h.update(text); h.finalize()
tests = {
    "X25519 exchange": lambda: a.exchange(peer), "Ed25519 sign": lambda: s.sign(text),
    "HKDF": lambda: HKDF(hashes.SHA256(), 32, None, b"info").derive(k), "HMAC": mac, "SHA-256": sha,
    "Scrypt (n=2^14)": lambda: Scrypt(b"s" * 16, 32, 2**14, 8, 1).derive(b"pw"),
    "AES-GCM encrypt": lambda: AESGCM(k).encrypt(os.urandom(12), text, None),
    "ChaCha20-Poly1305 encrypt": lambda: ChaCha20Poly1305(k).encrypt(os.urandom(12), text, None)}
out = {}
for name, f in tests.items():
    n = 10 if "Scrypt" in name else 200
    samples = []
    for _ in range(n):
        t = time.perf_counter_ns(); f(); samples.append(time.perf_counter_ns() - t)
    out[name] = statistics.median(samples) / 1000
json.dump(out, open(sys.argv[1], "w"))
"""


def micro(recorded: bool) -> dict:
    """Median time of one call in microseconds."""
    with tempfile.TemporaryDirectory() as folder:
        script, result = Path(folder) / "micro.py", Path(folder) / "result.json"
        script.write_text(MICRO)
        command = [sys.executable, str(script), str(result)]
        if recorded:
            runner.record(command, {"trial": True}, quiet=True)
        else:
            subprocess.run(command, check=True)
        return json.loads(result.read_text())


def whole_app(repeats: int) -> list[dict]:
    """Full scenarios with and without recorder and relay, taking turns so drift hits both the same."""
    rows = []
    for app_id, scenario in (("lockchat", "group_life"), ("lockshare", "project_folder")):
        app = runner.apps()[app_id]
        for n in range(repeats):
            for recorded in (False, True):
                if recorded:
                    seconds = runner.load(runner.run_scenario(app_id, scenario, trial=True))[0].meta["seconds"]
                else:
                    t = time.perf_counter()
                    subprocess.run([sys.executable, "-m", f"labs.{app_id}.main", "--scenario", scenario, "--options",
                                    json.dumps(app["weak_options"])], check=True, capture_output=True, cwd=runner.ROOT)
                    seconds = time.perf_counter() - t
                rows.append({"app": app_id, "repeat": n, "recorded": recorded, "seconds": round(seconds, 3)})
    return rows


def ratchet_trace(messages: int):
    """A long chat with a chain of keys, written straight as a trace. Used only to measure scaling."""
    from keyfall.graph import Trace

    ops = [{"n": 0, "t": 0, "device": "bob", "role": "phone", "op": "random", "source": "test", "out": ["c0", 32]}]
    seen = {}
    for i in range(messages):
        base = {"t": i + 1, "device": "bob", "role": "phone"}
        ops += [
            {**base, "op": "hmac", "hash": "sha256", "key": [f"c{i}", 32], "ins": [], "out": [f"m{i}", 32]},
            {**base, "op": "hmac", "hash": "sha256", "key": [f"c{i}", 32], "ins": [], "out": [f"c{i + 1}", 32]},
            {**base, "op": "store", "name": "chain", "val": [f"c{i + 1}", 32], "ct": None},
            {**base, "op": "item", "uid": f"u{i}", "kind": "message", "name": f"m{i}", "pt": [f"t{i}", 20]},
            {**base, "op": "seal", "alg": "AESGCM", "key": [f"m{i}", 32], "ct": [f"x{i}", 36], "pt": [f"t{i}", 20],
             "nonce": [f"n{i}", 12, 0], "aad": None, "item": f"u{i}"}]
        seen[f"x{i}"] = {"t": i, "msg": i, "path": None, "enc": "raw", "off": 0, "len": 36}
    return Trace({}, ops, [], seen)


def scaling(sizes: list[int]) -> list[dict]:
    rows = []
    for n in sizes:
        trace = ratchet_trace(n)
        builds, answers = [], []
        for _ in range(5):
            t = time.perf_counter()
            g = build(trace)
            builds.append(time.perf_counter() - t)
            t = time.perf_counter()
            analyze(g, "stolen_device", "bob", n // 2)
            answers.append(time.perf_counter() - t)
        rows.append({"messages": n, "nodes": len(g.nodes), "edges": len(g.edges),
                     "build_ms": round(statistics.median(builds) * 1000, 2),
                     "analyze_ms": round(statistics.median(answers) * 1000, 2)})
    return rows


# ---- scores --------------------------------------------------------------------------------------------------


def score(rows: list[dict], tool: str) -> dict:
    """missed: readable in truth, but the tool did not say READABLE.
    false: the tool said READABLE, but it was not readable.
    unsure: the tool said UNKNOWN where the truth was a clear yes or no."""
    c = {"items": len(rows), "correct": 0, "missed": 0, "false": 0, "unsure": 0, "other": 0}
    for r in rows:
        truth, said = r["truth"], r[tool]
        if said == truth:
            c["correct"] += 1
        elif truth == READABLE:
            c["missed"] += 1
        elif said == READABLE:
            c["false"] += 1
        elif said == UNKNOWN:
            c["unsure"] += 1
        else:
            c["other"] += 1  # called safe although the truth is UNKNOWN
    return c


def run_all(quick: bool = False) -> None:
    started = time.time()
    OUT.mkdir(exist_ok=True)
    say = lambda text: print(f"[{time.time() - started:5.1f}s] {text}", flush=True)  # noqa: E731

    say(f"Tiny protocols ({len(PROTOCOLS)})")
    with ThreadPoolExecutor(WORKERS) as pool:
        tiny_results = list(pool.map(tiny_one, PROTOCOLS))
    tiny = [r for rows, _ in tiny_results for r in rows]
    save("tiny", tiny)

    graphs = 1000 if quick else 5000
    say(f"Random graphs ({graphs})")
    with ProcessPoolExecutor(WORKERS) as pool:
        block = graphs // 20
        rand = [r for rows in pool.map(random_block, [range(i, i + block) for i in range(0, graphs, block)]) for r in rows]
    save("random", rand)

    jobs = [(a["id"], s["id"], c) for a in runner.apps().values() for s in a["scenarios"]
            for n in range(len(a["fixes"]) + 1) for c in itertools.combinations([f["id"] for f in a["fixes"]], n)]
    # All sets of up to three fixes for the main script, single fixes for the shorter one.
    jobs = [j for j in jobs if len(j[2]) <= (1 if quick or j[1] == "two_removals" else 3)]
    say(f"Demo apps ({len(jobs)} set-ups, each attacked for real)")
    with ProcessPoolExecutor(WORKERS) as pool:
        results = list(pool.map(demo_one, jobs))
    demo = [r for rows, _, _ in results for r in rows]
    sizes = [s for _, s, _ in results]
    save("demo", demo)

    counts = [f for _, fs in tiny_results for f in fs] + [f for _, _, fs in results for f in fs]
    faults = [{"fault": f, "what": FAULTS[f][0], "noticed_by_attack": sum(c["attack"] for c in counts if c["fault"] == f),
               "noticed_by_answers": sum(c["answers"] for c in counts if c["fault"] == f)} for f in FAULTS]
    save("faults", faults)
    lint = linter()
    save("linter", lint)

    net = network_facts()
    save("network", net)

    say("Timing (alone)")
    repeats = 3 if quick else 7
    # Take turns, then keep the best round of each: a round can only be slowed down by other work.
    rounds = [(micro(False), micro(True)) for _ in range(3 if quick else 5)]
    plain, taped = ({k: min(r[side][k] for r in rounds) for k in rounds[0][0]} for side in (0, 1))
    calls = [{"operation": k, "plain_us": round(plain[k], 1), "recorded_us": round(taped[k], 1),
              "added_us": round(taped[k] - plain[k], 1)} for k in plain]
    save("overhead_calls", calls)
    save("overhead_rounds", [{"round": n, "recorded": bool(side), **r[side]} for n, r in enumerate(rounds) for side in (0, 1)])
    whole = whole_app(repeats)
    save("overhead_apps", whole)
    scale = scaling([100, 300, 1000, 3000] + ([] if quick else [10000]))
    save("scaling", scale)
    save("graph_sizes", sizes)

    sets = {"Tiny protocols": tiny, "Random graphs": rand, "Demo apps": demo}
    summary = {
        "made": time.strftime("%Y-%m-%d %H:%M"), "quick": quick,
        "machine": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "scores": {name: {tool: score(rows, tool) for tool in TOOLS} for name, rows in sets.items()},
        "cases": {"Tiny protocols": len(PROTOCOLS), "Random graphs": graphs,
                  "Demo apps": len({r["case"] for r in demo})},
        "healing_correct": len({r["case"] for r in tiny if r["healing_expected"] == r["healing_found"]}),
        "proof_mismatches": sum(not r["proof_agrees"] for r in demo + tiny),
        "prediction_only": sum(r["prediction_only"] for r in tiny), "faults": faults, "linter": lint, "network": net,
        "calls": calls, "scaling": scale,
        "apps": {a: {("recorded" if rec else "plain"): round(statistics.median(
            r["seconds"] for r in whole if r["app"] == a and r["recorded"] == rec), 3) for rec in (False, True)}
            for a in sorted({r["app"] for r in whole})},
        "graph_sizes": {a: {k: [min(s[k] for s in sizes if s["app"] == a), max(s[k] for s in sizes if s["app"] == a)]
                            for k in ("recorded_steps", "nodes", "edges", "messages")} for a in {s["app"] for s in sizes}},
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    say("Tables and charts")
    from evaluation.charts import draw, write_tables

    write_tables(summary, OUT)
    draw(summary, OUT)
    print((OUT / "RESULTS.md").read_text())
    runner.forget_trials()  # the raw results are saved, so the lab secrets can go
    say(f"Done. Everything is in {OUT}")
    if summary["proof_mismatches"]:
        sys.exit("ENGINE ERROR: some predictions did not match the real attack. See demo.csv.")


if __name__ == "__main__":
    run_all("--quick" in sys.argv)
