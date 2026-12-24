"""The `keyfall` command."""

from __future__ import annotations

import argparse
import atexit
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

from .paths import clean


def _latest(run_id: str | None) -> str:
    from .runner import list_runs

    if run_id:
        return run_id
    runs = list_runs()
    if not runs:
        sys.exit("There are no runs yet. Try: keyfall scenario lockchat")
    return runs[0]["run_id"]


def _question(a) -> tuple[str, str, str | None, int]:
    """Fill in sensible defaults for a disaster question."""
    from .engine import steps_of
    from .runner import load
    from .view import devices_in_order

    run_id = _latest(a.run)
    _, g = load(run_id)
    device = a.device
    if a.disaster == "broken_x25519":
        device = None
    elif not device:
        role = "server" if a.disaster == "leaked_server" else "phone"
        device = next((d["name"] for d in devices_in_order(g) if d["role"] == role), None)
        if device is None:
            sys.exit(f"This run has no {role}. Name a device with --device.")
    last = len(steps_of(g)) - 1
    return run_id, a.disaster, device, last if a.step is None else a.step


def cmd_run(a) -> None:
    from .runner import load, record

    command = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not command:
        sys.exit("Give the app's command after --, for example: keyfall run -- python my_app.py")
    ports = None
    if a.relay:
        listen, _, target = a.relay.partition(":")
        ports = int(listen), int(target)
    run_id = record(command, {"name": a.name} if a.name else None, relay=ports)
    trace, g = load(run_id)
    print(f"\nRun {run_id}: {len(trace.ops)} steps recorded, {len(trace.traffic)} messages captured, "
          f"{len(g.items)} items to report on.")
    for w in g.warnings:
        print("  warning:", w)
    print("Next: keyfall analyze --disaster stolen_device --device NAME")


def cmd_scenario(a) -> None:
    from .runner import run_scenario

    print(run_scenario(a.app, a.scenario or _first_scenario(a.app), a.fix or []))


def _first_scenario(app_id: str) -> str:
    from .runner import apps

    if app_id not in apps():
        sys.exit(f"unknown app {app_id}. Known apps: {', '.join(apps())}")
    return apps()[app_id]["scenarios"][0]["id"]


def cmd_apps(_) -> None:
    from .runner import apps

    for app in apps().values():
        print(f"{app['id']}: {app['about']}")
        for s in app["scenarios"]:
            print(f"  scenario {s['id']}: {s['about']}")
        for f in app["fixes"]:
            print(f"  fix {f['id']}: {f['about']}")


def cmd_runs(_) -> None:
    from .runner import list_runs

    for r in list_runs():
        what = f"{r['app']}/{r['scenario']} fixes={','.join(r['fixes']) or 'none'}" if r.get("app") else r["command"]
        print(r["run_id"], what, "" if r["has_secrets"] else "(secrets deleted, cannot be proved)")


def cmd_analyze(a) -> None:
    from .view import analysis_view

    s = analysis_view(*_question(a), active=a.active)
    print(f"{s['disaster_name']}{' of ' + s['device'] if s['device'] else ''} after step {s['step']}")
    for i in s["items"]:
        print(f"  {i['status']:<14} {i['when']:<7} {i['name']}")
        if a.paths:
            for n, step in enumerate(i["path"], 1):
                print(f"        {n}. {step['text']}")
    print(f"Past: {s['past']['readable']} of {s['past']['total']} readable. "
          f"Future: {s['future']['readable']} of {s['future']['total']} readable.")
    print("Healing:", s["healing"]["text"])
    for i in s["impersonation"]:
        print("Impersonation:", i["text"])
    for w in s["warnings"]:
        print("Warning:", w)
    print(s["assumption"])


def cmd_riskmap(a) -> None:
    from .view import risk_view

    r = risk_view(_latest(a.run), a.disaster, a.active)
    print(f"Items exposed (of {r['total']}) if the disaster happens after each step.")
    print(" " * 12 + "".join(f"{s['n']:>4}" for s in r["steps"]))
    for row in r["rows"]:
        print(f"{row['device'] or 'everyone':<12}" + "".join(f"{c['readable'] + c['unknown']:>4}" for c in row["cells"]))
    w = r["worst"]
    print(f"Worst case: {w['exposed']} items, {w['device'] or 'everyone'} after step {w['step']}.")


def cmd_network(a) -> None:
    from .view import network_view

    n = network_view(_latest(a.run))
    w = n["wire"]
    if w:
        print(f"On the network: {w['version']}, {w['cipher']}, key exchange {w['group']}"
              f"{' (post-quantum hybrid)' if w['post_quantum'] else ''}.")
        print(f"  {w['records']} records, {w['bytes']:,} bytes. Searched for {w['searched']} pieces of app data: "
              f"{w['found']} visible.")
        print(f"  A listener still learns the exact size of {w['sizes_learned']} of {w['of']} items.")
    else:
        print("This run has no network capture.")
    print(f"At the server: {n['app_messages']} messages. It learns the exact length of {n['length_known']} of "
          f"{n['messages']} messages, which have {n['size_classes']} different sizes.")


def cmd_pcap(a) -> None:
    from .paths import run_dir, write_private
    from .pcap import to_pcap

    run_id = _latest(a.run)
    out = Path(a.out or f"keyfall-{run_id}.pcap")
    write_private(out, to_pcap(run_dir(run_id) / "wire.jsonl"))
    print(f"Wrote {out}. TLS bytes are real; KeyFall made the IP and TCP headers around them.")


def cmd_prove(a) -> None:
    from .engine import analyze, time_after_step
    from .proof import prove
    from .runner import load

    run_id, disaster, device, step = _question(a)
    _, g = load(run_id)
    r = prove(g, analyze(g, disaster, device, time_after_step(g, step), active=a.active), run_id)
    for row in r["rows"]:
        missing = "(prediction only, not proved)" if row["unproved"] else "(could not be read)"
        print(f"  {row['predicted']:<14} {row['name']}: {row['text'] or missing}")
    print(f"The attacker read {r['opened']} of {r['total']} items. It tried {r['brute_tries']} extra key and "
          f"ciphertext pairs; {r['brute_opened']} worked. Isolation: {r['isolation']}.")
    if r["unproved"]:
        print(f"{r['unproved']} items depend on the attacker sending messages. KeyFall predicts these but does not run "
              "such an attack.")
    if r["simulated_break"]:
        print("X25519 was not really broken: the lab handed over the private keys.")
    print("\n".join(r["errors"]) if r["errors"] else "Prediction and proof agree on every item that was attacked.")
    sys.exit(1 if r["errors"] else 0)


def cmd_fix(a) -> None:
    from .fixes import find_smallest_fix

    from .runner import forget_trials

    atexit.register(forget_trials)
    f = find_smallest_fix(*_question(a), progress=lambda d, n, label: print(f"  [{d}/{n}] {label}", file=sys.stderr))
    print(f["message"])
    if f["best"]:
        x = f["best"]["extra"]
        print(f"Extra cost: {x['messages']:+d} messages, {x['bytes']:+d} bytes, {x['crypto_ops']:+d} crypto operations.")
        print("Healing after the fix:", f["best"]["healing"]["text"])
    for n in f["notes"] + f["engine_errors"]:
        print("-", n)


def cmd_report(a) -> None:
    from .fixes import ACTIVE_ADVICE, find_smallest_fix
    from .paths import write_private
    from .report import build_report

    from .runner import forget_trials

    atexit.register(forget_trials)
    q = _question(a)
    if a.active and a.with_fix:
        sys.exit("keyfall: " + ACTIVE_ADVICE)
    fix = find_smallest_fix(*q) if a.with_fix else None
    out = Path(a.out or f"keyfall-report-{q[0]}.html")
    write_private(out, build_report(*q, fix, a.active))
    print(f"Wrote {out}. It contains decrypted lab messages.")


def _port_in_use(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def cmd_serve(a) -> None:
    from .runner import forget_trials
    from .server import serve

    atexit.register(forget_trials)
    if _port_in_use(a.port):
        sys.exit(f"Port {a.port} is already in use. Stop the other program or pick another: --port 8766")
    url = f"http://127.0.0.1:{a.port}/{getattr(a, 'query', '')}"
    print(f"KeyFall is at {url}  (press Ctrl+C to stop)")
    if not a.no_open:
        def later() -> None:
            while not _port_in_use(a.port):
                time.sleep(0.1)
            webbrowser.open(url)

        threading.Thread(target=later, daemon=True).start()
    serve(a.port)


def cmd_demo(a) -> None:
    from .runner import apps, run_scenario

    print("Recording the demo apps with fresh random keys...")
    first = None
    for app in apps().values():
        for s in app["scenarios"]:
            run_id = run_scenario(app["id"], s["id"])
            first = first or run_id
            print(f"  {app['name']}, {s['name']}: {run_id}")
    a.query = f"?run={first}"
    cmd_serve(a)


def cmd_clean(a) -> None:
    gone = clean(a.all)
    print("Deleted: " + ", ".join(gone) if gone else "Nothing to delete.")


def cmd_eval(a) -> None:
    from evaluation.run_eval import run_all

    run_all(quick=a.quick)


def main(argv: list[str] | None = None) -> None:
    os.umask(0o077)  # new files are private to the owner
    p = argparse.ArgumentParser(prog="keyfall", description="If this secret is stolen now, what can the attacker read?")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run", help="run a Python app under the recorder")
    s.add_argument("--name", help="a name for this run")
    s.add_argument("--relay", metavar="LISTEN:TARGET", help="also capture traffic: clients connect to LISTEN")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_run)
    s = sub.add_parser("scenario", help="record one demo scenario")
    s.add_argument("app")
    s.add_argument("scenario", nargs="?")
    s.add_argument("--fix", action="append", metavar="FIX", help="switch on a fix; can be repeated")
    s.set_defaults(func=cmd_scenario)
    s = sub.add_parser("riskmap", help="exposure for a disaster at every moment")
    s.add_argument("run", nargs="?")
    s.add_argument("--disaster", default="stolen_device",
                   choices=["stolen_device", "removed_member", "leaked_server", "broken_x25519"])
    s.add_argument("--active", action="store_true")
    s.set_defaults(func=cmd_riskmap)
    s = sub.add_parser("network", help="what the traffic shows without any key")
    s.add_argument("run", nargs="?")
    s.set_defaults(func=cmd_network)
    s = sub.add_parser("pcap", help="save the network capture for Wireshark")
    s.add_argument("run", nargs="?")
    s.add_argument("--out")
    s.set_defaults(func=cmd_pcap)
    sub.add_parser("apps", help="list demo apps, scenarios and fixes").set_defaults(func=cmd_apps)
    sub.add_parser("runs", help="list recorded runs").set_defaults(func=cmd_runs)
    for name, func, text in (("analyze", cmd_analyze, "show what a disaster exposes"),
                             ("prove", cmd_prove, "run the real attack and compare"),
                             ("fix", cmd_fix, "find the smallest fix"),
                             ("report", cmd_report, "write a self-contained HTML report")):
        s = sub.add_parser(name, help=text)
        s.add_argument("run", nargs="?", help="run ID (default: the newest run)")
        s.add_argument("--disaster", default="stolen_device",
                       choices=["stolen_device", "removed_member", "leaked_server", "broken_x25519"])
        s.add_argument("--device")
        s.add_argument("--step", type=int, help="the disaster happens after this step (default: the last)")
        if name != "fix":
            s.add_argument("--active", action="store_true",
                           help="the thief also sends messages in the owner's name (prediction only)")
        if name == "analyze":
            s.add_argument("--paths", action="store_true", help="also show how each item is reached")
        if name == "report":
            s.add_argument("--out")
            s.add_argument("--with-fix", action="store_true", help="also search for the smallest fix")
        s.set_defaults(func=func)
    for name, func, text in (("serve", cmd_serve, "open the dashboard"),
                             ("demo", cmd_demo, "record the demos and open the dashboard")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--port", type=int, default=8765)
        s.add_argument("--no-open", action="store_true", help="do not open the browser")
        s.set_defaults(func=func)
    s = sub.add_parser("eval", help="run the full evaluation")
    s.add_argument("--quick", action="store_true")
    s.set_defaults(func=cmd_eval)
    s = sub.add_parser("clean", help="delete the lab secrets")
    s.add_argument("--all", action="store_true", help="also delete recorded runs")
    s.set_defaults(func=cmd_clean)

    a = p.parse_args(argv)
    try:
        a.func(a)
    except (ValueError, FileNotFoundError, RuntimeError) as err:
        sys.exit(f"keyfall: {err}")
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    main()
