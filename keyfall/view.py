"""Shapes a run into the data that the dashboard and the report draw."""

from __future__ import annotations

from . import runner
from .engine import DISASTERS, analyze, risk_map, step_at, steps_of, summary, time_after_step
from .graph import Graph
from .paths import run_dir
from .proof import Vault
from .traffic import analyse_traffic


def devices_in_order(g: Graph) -> list[dict]:
    """Users in the order they joined, then servers. The scenario script itself is left out."""
    joined = [e["details"].get("who") for e in g.events if e["kind"] == "join"]
    # A process that only wrote timeline marks is not a device.
    busy = {x[1] for x in g.touched} | {x[1] for x in g.holdings} | {i.device for i in g.items.values()}
    real = [d for d in g.devices.values() if d["role"] != "script" and d["name"] in busy]

    def rank(d: dict) -> tuple:
        return (d["role"] == "server", joined.index(d["name"]) if d["name"] in joined else 999, d["name"])

    return [{"name": d["name"], "role": d["role"]} for d in sorted(real, key=rank)]


def run_view(run_id: str) -> dict:
    trace, g = runner.load(run_id)
    app = runner.apps().get(trace.meta.get("app"), {})
    scenario = next((s for s in app.get("scenarios", []) if s["id"] == trace.meta.get("scenario")), {})
    by_plain = {p: i.uid for i in g.items.values() for p in i.plaintexts}
    steps = steps_of(g)
    first: dict[tuple, dict] = {}
    for d in g.deliveries:
        uid = by_plain.get(d["node"])
        if uid and d["device"] != g.items[uid].device:
            first.setdefault((uid, d["device"]), {"uid": uid, "device": d["device"], "step": step_at(g, d["t"])})
    return {
        "run_id": run_id, "app": app.get("id"), "app_name": app.get("name", "Your app"),
        "app_about": app.get("about", trace.meta.get("command", "")), "scenario": scenario.get("id"),
        "scenario_name": scenario.get("name", "Recorded run"), "scenario_about": scenario.get("about", ""),
        "fixes_on": trace.meta.get("fixes", []),
        "fixes": [{k: f[k] for k in ("id", "name", "about")} for f in app.get("fixes", [])],
        "network_fixes": [{k: f[k] for k in ("id", "name", "about")} for f in app.get("network_fixes", [])],
        "weaknesses": app.get("weaknesses", []), "suggest": scenario.get("suggest"),
        "seconds": trace.meta.get("seconds"), "steps": steps, "devices": devices_in_order(g),
        "items": [{"uid": i.uid, "name": i.name, "kind": i.kind, "device": i.device, "size": i.size,
                   "t": i.t, "step": step_at(g, i.t)} for i in sorted(g.items.values(), key=lambda i: i.t)],
        "events": [{**e, "step": step_at(g, e["t"])} for e in g.events if e["kind"] != "step"],
        "deliveries": list(first.values()), "warnings": g.warnings,
        "counts": {"ops": len(trace.ops), "messages": len(trace.traffic), "nodes": len(g.nodes),
                   "edges": len(g.edges)},
    }


def analysis_view(run_id: str, disaster: str, device: str | None, step: int, active: bool = False) -> dict:
    _, g = runner.load(run_id)
    a = analyze(g, disaster, device, time_after_step(g, step), active=active)
    out = summary(g, a)
    out["step"] = step
    out["reached"] = sorted(n for n in a.known if n not in g.public)
    if "at" in a.healing:
        out["healing"] = {**a.healing, "step": step_at(g, a.healing["at"])}
    return out


def risk_view(run_id: str, disaster: str, active: bool = False) -> dict:
    if disaster not in DISASTERS:
        raise ValueError(f"unknown disaster: {disaster}")
    _, g = runner.load(run_id)
    server = disaster == "leaked_server"
    devices = [d["name"] for d in devices_in_order(g) if (d["role"] == "server") == server]
    return risk_map(g, disaster, devices, active and disaster == "stolen_device")


def network_view(run_id: str) -> dict:
    _, g = runner.load(run_id)
    try:  # the real messages are only used to check that none of them shows on the wire
        truth = Vault(run_id).items
    except FileNotFoundError:
        truth = None
    return analyse_traffic(g, run_dir(run_id), truth)


KIND_ROWS = {
    "private key": "private", "signing key": "private", "passphrase": "private",
    "public key": "public", "parameter": "public", "constant": "public",
    "shared secret": "shared", "derived key": "derived", "hash": "derived", "random": "derived",
    "key": "derived", "value": "derived", "ciphertext": "cipher", "plaintext": "plain", "item": "item",
}


def graph_view(run_id: str) -> dict:
    """Nodes and edges for drawing. Plain parameters that lead nowhere are left out."""
    _, g = runner.load(run_id)
    # A key made by a random generator and used only for encryption is still a key.
    sealing = {e.inputs[0] for e in g.edges if e.rule == "decrypt"}
    useful = set()
    for e in g.edges:
        useful.update(e.inputs)
        useful.add(e.output)
    nodes = [{"id": n.id, "kind": n.kind, "row": "message" if n.id in sealing else KIND_ROWS.get(n.kind, "derived"),
              "label": n.label, "device": n.device, "step": step_at(g, n.t), "t": n.t,
              "unknown": n.id in g.unknown, "captured": n.id in g.traffic}
             for n in g.nodes.values() if n.id in useful]
    return {"nodes": nodes, "edges": [{"rule": e.rule, "in": list(e.inputs), "out": e.output,
                                       "broken_only": bool(e.needs_broken)} for e in g.edges]}


__all__ = ["DISASTERS", "analysis_view", "graph_view", "network_view", "risk_view", "run_view", "devices_in_order"]
