"""Writes one self-contained HTML file: no scripts, no fonts or images from elsewhere."""

from __future__ import annotations

from html import escape
from datetime import datetime

from . import runner
from .engine import READABLE, SAFE
from .proof import prove
from .engine import analyze, time_after_step
from .view import analysis_view, network_view, risk_view, run_view

MARK = {READABLE: ("open", "Exposed"), SAFE: ("shut", "Not reachable"), "UNKNOWN": ("unk", "Unknown")}

CSS = """
:root{--ink:#14213d;--soft:#53607a;--line:#c9d1de;--paper:#f7f9fc;--open:#c5281c;--shut:#0b6e6e;--unk:#8a5a00}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:1040px;margin:auto;padding:40px 28px 80px}h1{font-size:34px;line-height:1.2;margin:0 0 8px;text-wrap:balance}
h2{font-size:22px;margin:44px 0 12px}p{max-width:72ch}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-weight:600}
.open{color:var(--open)}.shut{color:var(--shut)}.unk{color:var(--unk)}.tag{font-weight:700;white-space:nowrap}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:20px;margin:28px 0;border-top:2px solid var(--ink);padding-top:16px}
.facts b{display:block;font-size:26px}.soft{color:var(--soft)}ol{padding-left:22px}details{border-bottom:1px solid var(--line);padding:8px 0}
summary{cursor:pointer}.err{border:3px solid var(--open);padding:12px 16px;color:var(--open);font-weight:700}
.scroll{overflow-x:auto}svg text{font:13px system-ui,sans-serif;fill:var(--ink)}@media print{details{break-inside:avoid}}
"""


def _timeline(run: dict, a: dict) -> str:
    """The timeline as an inline SVG. Shape as well as color shows the status."""
    steps, devs = run["steps"], run["devices"]
    left, col, row = 90, max(30, 900 // max(1, len(steps))), 46
    w, h = left + col * len(steps) + 20, row * len(devs) + 60
    x = lambda s: left + col * s + col / 2  # noqa: E731
    y = {d["name"]: 34 + row * i + row / 2 for i, d in enumerate(devs)}
    out = [f'<svg viewBox="0 0 {w} {h}" width="{w}" role="img" aria-label="Timeline of the run">']
    for d in devs:
        out.append(f'<line x1="{left}" x2="{w - 10}" y1="{y[d["name"]]}" y2="{y[d["name"]]}" stroke="#c9d1de"/>'
                   f'<text x="4" y="{y[d["name"]] + 5}">{escape(d["name"])}</text>')
    for i in a["items"]:
        step = next(r["step"] for r in run["items"] if r["uid"] == i["uid"])
        cx, cy = x(step), y.get(i["device"], 20)
        title = f"<title>{escape(i['name'])}: {MARK[i['status']][1]}</title>"
        if i["status"] == READABLE:
            shape = f'<rect x="{cx - 9}" y="{cy - 9}" width="18" height="18" fill="#c5281c">{title}</rect>'
        elif i["status"] == SAFE:
            shape = f'<circle cx="{cx}" cy="{cy}" r="8" fill="#f7f9fc" stroke="#0b6e6e" stroke-width="3">{title}</circle>'
        else:
            shape = (f'<path d="M{cx} {cy - 11}l11 11l-11 11l-11 -11z" fill="#fff3d6" stroke="#8a5a00" '
                     f'stroke-width="2" stroke-dasharray="4 2">{title}</path>')
        out.append(shape)
    if a["disaster"] != "broken_x25519":
        tx = left + col * (a["step"] + 1)
        out.append(f'<line x1="{tx}" x2="{tx}" y1="14" y2="{h - 24}" stroke="#14213d" stroke-width="3"/>'
                   f'<text x="{tx + 6}" y="20" font-weight="700">theft</text>')
    out.append(f'<text x="{left}" y="{h - 6}">Square: exposed. Ring: not reachable. Dashed diamond: unknown.</text></svg>')
    return "".join(out)


def build_report(run_id: str, disaster: str, device: str | None, step: int, fix: dict | None = None,
                 active: bool = False) -> str:
    run, a = run_view(run_id), analysis_view(run_id, disaster, device, step, active)
    _, g = runner.load(run_id)
    try:
        proof = prove(g, analyze(g, disaster, device, time_after_step(g, step), active=active), run_id)
    except FileNotFoundError as err:
        proof = {"missing": str(err)}
    e = escape
    who = f" ({e(device)})" if device else ""
    h = [f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>"
         f"<title>KeyFall report: {e(run['app_name'])}</title><style>{CSS}</style><main>",
         f"<h1>{a['all']['readable']} of {a['all']['total']} items are exposed</h1>",
         f"<p>{e(a['disaster_name'])}{who} after step {step}, \"{e(run['steps'][step]['label'])}\". "
         f"App: {e(run['app_name'])}, {e(run['scenario_name'].lower())}. "
         + ("The attacker also sends messages in the owner's name. " if active else "") +
         f"Fixes switched on: {e(', '.join(f['name'] for f in run['fixes'] if f['id'] in run['fixes_on']) or 'none')}.</p>",
         f"<p class=soft>Run {e(run_id)}. Written {datetime.now():%d %B %Y, %H:%M}. "
         "This file contains decrypted lab messages.</p>"]
    if proof.get("errors"):
        h.append("<div class=err>" + "<br>".join(map(e, proof["errors"])) + "</div>")
    h.append("<div class=facts>"
             f"<div><b>{a['past']['readable']} of {a['past']['total']}</b>past items exposed</div>"
             f"<div><b>{a['future']['readable']} of {a['future']['total']}</b>future items exposed</div>"
             f"<div><b>{ {'healed': 'Heals', 'immediate': 'Heals at once', 'never': 'Never heals', 'unknown': 'Unknown', 'no_data': 'No later data'}[a['healing']['state']] }</b>{e(a['healing']['text'])}</div>"
             f"<div><b>{'Yes' if a['impersonation'] else 'No'}</b>impersonation risk</div></div>")
    h.append(f"<h2>Timeline</h2><div class=scroll>{_timeline(run, a)}</div>")
    for w in a["impersonation"]:
        h.append(f"<p>{e(w['text'])}</p>")
    if a["warnings"]:
        h.append("<h2>Warnings</h2><ul>" + "".join(f"<li>{e(w)}</li>" for w in a["warnings"]) + "</ul>")
    risk = risk_view(run_id, disaster, active)
    h.append("<h2>If it happened at another moment</h2><p>Items exposed after each step.</p><div class=scroll><table>"
             "<tr><th>Device" + "".join(f"<th>{s['n']}" for s in risk["steps"]) + "</tr>" + "".join(
        f"<tr><td>{e(r['device'] or 'everyone')}" + "".join(f"<td>{c['readable'] + c['unknown']}" for c in r["cells"])
        for r in risk["rows"]) + "</table></div>")
    net = network_view(run_id)
    if w := net["wire"]:
        h.append(f"<h2>What the network shows</h2><p>{e(w['version'])} with {e(w['cipher'])} and key exchange "
                 f"{e(w['group'])}. {w['found']} of {w['searched']} pieces of app data were visible on the wire. A "
                 f"listener still learns the exact size of {w['sizes_learned']} of {w['of']} items. The server learns the "
                 f"exact length of {net['length_known']} of {net['messages']} messages.</p>")
    h.append("<h2>Every item, and the path that exposed it</h2>")
    for i in a["items"]:
        cls, word = MARK[i["status"]]
        head = f"<span class='tag {cls}'>{word}</span> {e(i['name'])} <span class=soft>({i['when']})</span>"
        if i["path"]:
            h.append(f"<details><summary>{head}</summary><ol>" +
                     "".join(f"<li>{e(s['text'])}</li>" for s in i["path"]) + "</ol></details>")
        else:
            h.append(f"<details><summary>{head}</summary><p>No rule leads from what the attacker has to this item.</p></details>")
    h.append("<h2>Proof by attack</h2>")
    if "missing" in proof:
        h.append(f"<p>{e(proof['missing'])}</p>")
    else:
        verdict = "Prediction and proof agree on every item." if proof["ok"] else "ENGINE ERROR: see the top of this report."
        h.append(f"<p>{verdict} The attacker opened {proof['opened']} of {proof['total']} items. It also tried every "
                 f"key it had on every closed ciphertext: {proof['brute_tries']} tries, {proof['brute_opened']} opened. "
                 f"Isolation: {e(proof['isolation'])}.</p>")
        if proof["unproved"]:
            h.append(f"<p>{proof['unproved']} items depend on the attacker sending messages. KeyFall only predicts these. "
                     "It does not run such an attack, so they are not proved.</p>")
        if proof["simulated_break"]:
            h.append("<p>X25519 was not really broken. The lab gave the attacker the private keys that a future "
                     "computer might compute.</p>")
        h.append("<div class=scroll><table><tr><th>Item<th>Predicted<th>What the attacker read</tr>" + "".join(
            f"<tr><td>{e(r['name'])}<td>{MARK[r['predicted']][1]}<td>{e(r['text'] or ('Not proved: prediction only' if r['unproved'] else 'Could not read it'))}</tr>"
            for r in proof["rows"]) + "</table></div>")
    if fix:
        h.append(f"<h2>Smallest fix</h2><p>{e(fix['message'])}</p>")
        if fix["best"]:
            x = fix["best"]["extra"]
            h.append(f"<p>Extra cost for the whole run: {x['messages']:+d} relay messages, {x['bytes']:+d} bytes, "
                     f"{x['crypto_ops']:+d} crypto operations.</p>")
        h += [f"<p>{e(n)}</p>" for n in fix["notes"]]
        h.append("<div class=scroll><table><tr><th>Fixes tried<th>Exposed<th>Messages<th>Bytes<th>Crypto operations<th>Proof</tr>" + "".join(
            f"<tr><td>{e(' + '.join(t['names']))}<td>{t['exposed']} of {t['total']}<td>{t['extra']['messages']:+d}"
            f"<td>{t['extra']['bytes']:+d}<td>{t['extra']['crypto_ops']:+d}<td>{'agrees' if t['proof_ok'] else 'ENGINE ERROR'}</tr>"
            for t in fix["tried"]) + "</table></div>")
    h.append(f"<h2>How to read this</h2><p>{e(a['assumption'])} The attacker is assumed to see all app-level "
             "ciphertext, as a malicious server or relay would. Results cover only the behaviour in this run.</p></main></html>")
    return "".join(h)
