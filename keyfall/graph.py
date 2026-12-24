"""Turns a recorded trace into a time-aware directed hypergraph.

A node is a value: a key, a public key, a ciphertext, a plaintext or a reported item.
An edge is one step an attacker could do. It may need several inputs together, which is why
this is a hypergraph and not a plain graph. Every node and edge carries the time it was
first recorded.

Node names:
  v:<id>    a value (key, public key, ciphertext, ...)
  p:<ctid>  the plaintext inside one particular ciphertext
  i:<uid>   a message, file or backup that we report on
  x:<pubid> the private key behind a public key whose owner was not recorded

There is nothing here that knows about a particular app.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path


CIPHER = {"AESGCM": "an AES-GCM key", "ChaCha20Poly1305": "a ChaCha20-Poly1305 key",
          "AES-CBC": "an AES-CBC key", "AES-CTR": "an AES-CTR key", "Fernet": "a Fernet key"}
DATA = "hashed or authenticated data"


@dataclass
class Node:
    id: str
    kind: str
    t: int
    device: str
    size: int = 0
    label: str = ""


@dataclass
class Edge:
    """All of `inputs` together give `output`."""

    rule: str
    inputs: tuple[str, ...]
    output: str
    t: int
    device: str
    params: dict = field(default_factory=dict)
    opaque: bool = False  # the app says these are linked, but the step cannot be repeated
    needs_broken: str | None = None  # only usable if this algorithm is broken


@dataclass
class Item:
    uid: str
    kind: str
    name: str
    t: int
    device: str
    size: int
    plaintexts: list[str] = field(default_factory=list)  # p: nodes that hold it


@dataclass
class Trace:
    meta: dict
    ops: list[dict]
    traffic: list[dict]
    seen: dict[str, dict]

    @classmethod
    def load(cls, path: Path) -> "Trace":
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            meta = {k: json.loads(v) for k, v in db.execute("SELECT key, value FROM meta")}
            ops = [{"n": n, "t": t, "device": d, "op": op, **json.loads(b)}
                   for n, t, d, op, b in db.execute("SELECT n,t,device,op,body FROM ops ORDER BY n")]
            traffic = [dict(zip(("n", "t", "conn", "dir", "size"), r))
                       for r in db.execute("SELECT n,t,conn,dir,size FROM traffic ORDER BY n")]
            seen = {r[0]: {"t": r[1], "msg": r[2], "path": json.loads(r[3]), "enc": r[4],
                           "off": r[5], "len": r[6], "inner": r[7]}
                    for r in db.execute("SELECT id,t,msg,path,enc,off,len,inner FROM seen")}
        finally:
            db.close()
        return cls(meta, ops, traffic, seen)


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []
        self.items: dict[str, Item] = {}
        self.holdings: list[tuple[int, str, str, str, tuple[str, ...]]] = []
        self.touched: list[tuple[int, str, str]] = []  # every secret a device handled
        self.traffic: dict[str, dict] = {}  # node -> where it was captured
        self.public: set[str] = set()  # known to everyone: constants and public parameters
        self.unknown: dict[str, str] = {}  # node -> why its origin is unknown
        self.signing: dict[str, str] = {}  # Ed25519 private key -> owner
        self.devices: dict[str, dict] = {}
        self.events: list[dict] = []
        self.warnings: list[str] = []
        self.deliveries: list[dict] = []
        self.constants: set[str] = set()
        self.x25519: dict[str, str] = {}  # public node -> private node
        self.kem: dict[str, str] = {}  # ML-KEM public node -> private node
        self.kem_cts: set[str] = set()  # ciphertexts that carry a shared secret
        self.decrypts: dict[str, dict] = {}  # p: node -> how to decrypt it
        self.signers: dict[str, str] = {}  # Ed25519 public node -> private node
        self.exchanges: list[dict] = []  # key exchanges, for the active attacker
        self.unclear: set[str] = set()  # stored values with parts that KeyFall could not recognize
        self.sealers: dict[str, set[str]] = defaultdict(set)  # key -> devices that encrypted with it
        self._edge_keys: set = set()
        self.into: dict[str, list[Edge]] = defaultdict(list)

    # ---- building blocks, also used directly by tests and tiny examples ----

    def node(self, nid: str, kind: str = "value", t: int = 0, device: str = "", size: int = 0) -> str:
        n = self.nodes.get(nid)
        if n is None:
            self.nodes[nid] = Node(nid, kind, t, device, size)
        elif n.kind == "value" and kind != "value":
            n.kind = kind
        return nid

    def edge(self, rule: str, inputs, output: str, t: int = 0, device: str = "", **kw) -> None:
        inputs = tuple(dict.fromkeys(i for i in inputs if i))
        key = (rule, inputs, output)
        if key in self._edge_keys or output in inputs:
            return
        self._edge_keys.add(key)
        for n in (*inputs, output):
            self.node(n, t=t, device=device)
        e = Edge(rule, inputs, output, t, device, **kw)
        self.edges.append(e)
        self.into[output].append(e)

    def ancestors(self, targets) -> set[str]:
        """Every value that could help to reach any of the targets."""
        found, todo = set(targets), list(targets)
        while todo:
            for e in self.into.get(todo.pop(), ()):
                for i in e.inputs:
                    if i not in found:
                        found.add(i)
                        todo.append(i)
        return found


def build(trace: Trace) -> Graph:
    g = Graph()
    created: set[str] = set()  # values we saw being made
    used_as_secret: dict[str, tuple[str, str]] = {}  # node -> (device, how it was used)
    carried: list[tuple[str, str]] = []  # (whole, part): the part's origin follows the whole
    names: dict[str, Counter] = defaultdict(Counter)
    fallback: dict[str, str] = {}
    sealed_items: dict[str, list[str]] = defaultdict(list)
    ct_plain: dict[str, str] = {}
    ct_first: dict[str, dict] = {}
    contained: dict[str, list[str]] = defaultdict(list)  # item -> plaintexts that hold it among other bytes
    holds_key: set[str] = set()
    loose_text: set[str] = set()  # texts stored on a device before any encryption
    priv_ops: list[dict] = []
    misplaced: list[tuple[str, str]] = []  # (warning, node) for secret-looking values in public places
    kem_ops: list[dict] = []
    unclear: list[tuple] = []

    def v(ref, kind: str = "value") -> str | None:
        return None if ref is None else g.node("v:" + ref[0], kind, t, dev, ref[1])

    def secret(ref, how: str, kind: str = "value") -> str | None:
        if ref is None:
            return None
        nid = v(ref, kind)
        used_as_secret.setdefault(nid, (dev, how))
        g.touched.append((t, dev, nid))
        return nid

    def made(ref, kind: str) -> str:
        nid = v(ref, kind)
        created.add(nid)
        g.touched.append((t, dev, nid))
        return nid

    def param(ref, how: str) -> str | None:
        """A public parameter needs no work from the attacker, unless a secret was put there."""
        if ref is None:
            return None
        if ref[2]:
            nid = secret(ref, how)
            misplaced.append((f"{dev} used a secret value as {how}, which standards treat as public. KeyFall treats "
                              "it as secret.", nid))
            fallback.setdefault(nid, how)
            return nid
        g.public.add(v(ref, "parameter"))
        return None

    for o in trace.ops:
        t, dev, op = o["t"], o["device"], o["op"]
        d = g.devices.setdefault(dev, {"name": dev, "role": o.get("role", "phone"), "t": t, "stores": False})
        d["role"] = o.get("role", d["role"])

        if op == "random":
            made(o["out"], "random")
        elif op == "keypair":
            alg = o["alg"]
            priv = secret(o["priv"], f"{alg} private key", "signing key" if alg == "Ed25519" else "private key")
            pub = v(o["pub"], "public key")
            if o["origin"] == "generate":
                created.add(priv)
            g.edge("public_key", [priv], pub, t, dev, params={"alg": alg})
            fallback.setdefault(priv, f"{dev}'s {alg} private key")
            fallback.setdefault(pub, f"{dev}'s {alg} public key")
            if alg == "X25519":
                g.x25519[pub] = priv
                g.edge("break_x25519", [pub], priv, t, dev, needs_broken="X25519")
            elif alg == "Ed25519":
                g.signing.setdefault(priv, dev)
                g.signers[pub] = priv
            else:
                g.kem[pub] = priv
        elif op == "dh":
            secret(o["priv"], "X25519 private key", "private key")
            made(o["out"], "shared secret")
            v(o["peer_pub"], "public key")
            v(o["own_pub"], "public key")
            fallback.setdefault("v:" + o["out"][0], "a Diffie-Hellman shared secret")
            priv_ops.append(o)
            g.exchanges.append({"t": t, "device": dev, "out": "v:" + o["out"][0], "guards": o.get("guards", [])})
        elif op in ("kem_seal", "kem_open"):
            if op == "kem_open":
                secret(o["priv"], "ML-KEM private key", "private key")
            v(o["pub"], "public key")
            g.kem_cts.add(v(o["ct"], "ciphertext"))
            made(o["out"], "shared secret")
            fallback.setdefault("v:" + o["out"][0], "an ML-KEM shared secret")
            kem_ops.append(o)
            g.exchanges.append({"t": t, "device": dev, "out": "v:" + o["out"][0], "guards": o.get("guards", [])})
        elif op in ("hkdf", "hkdf_extract", "hkdf_expand", "scrypt", "hmac", "hash"):
            kind = "hash" if op == "hash" else "derived key"
            ins = [secret(o.get("key"), "HMAC key"), secret(o.get("ikm"), "key derivation input"),
                   secret(o.get("salt"), "HKDF salt") if op.startswith("hkdf") else param(o.get("salt"), "a Scrypt salt"),
                   param(o.get("info"), "HKDF info")]
            ins += [secret(x, DATA) for x in o.get("ins", [])]
            out = made(o["out"], kind)
            g.edge(op, ins, out, t, dev, params={
                k: o[k] for k in ("hash", "length", "n", "r", "p", "label", "key", "ikm", "salt", "info", "ins")
                if o.get(k) is not None})
            what = {"scrypt": "a key made from a passphrase", "hash": "a hash",
                    "hmac": "a key derived with HMAC"}.get(op, "a derived key")
            fallback.setdefault(out, f'{what} ("{o["label"]}")' if o.get("label") else what)
        elif op in ("seal", "open"):
            key = secret(o["key"], CIPHER[o["alg"]], "key")
            ct = v(o["ct"], "ciphertext")
            pt = g.node("p:" + o["ct"][0], "plaintext", t, dev, o["pt"][1])
            fallback.setdefault(key, CIPHER[o["alg"]])
            hidden = [param(o["nonce"], "a nonce"), param(o["aad"], "associated data")]
            g.edge("decrypt", [key, ct, *hidden], pt, t, dev, params={
                "alg": o["alg"], "key": o["key"], "nonce": o["nonce"], "aad": o["aad"], "pad": bool(o.get("pad"))})
            g.decrypts.setdefault(pt, {"alg": o["alg"], "ct": ct, "nonce": o["nonce"], "aad": o["aad"],
                                       "pad": bool(o.get("pad"))})
            if op == "seal":
                g.sealers[key].add(dev)
            text = v(o["pt"])
            g.edge("same_bytes", [pt], text, t, dev)
            ct_plain[o["ct"][0]] = text
            carried.append((text, pt))
            if op == "seal":
                ct_first.setdefault(o["ct"][0], o)
                if o.get("item"):
                    sealed_items[o["item"]].append(pt)
            else:
                g.deliveries.append({"t": t, "device": dev, "node": pt})
        elif op == "contains":
            whole = g.node("p:" + o["ct"], "plaintext", t, dev)
            where = {k: o[k] for k in ("enc", "off", "len")}
            if o.get("out"):
                part = v(o["out"])
                holds_key.add(o["ct"])
                carried.append((whole, part))
            elif o.get("item"):
                part = g.node("i:" + o["item"], "item", t, dev)
                contained[o["item"]].append("p:" + o["ct"])
            else:
                part = g.node("p:" + o["pt_of"], "plaintext", t, dev)
            g.edge("extract", [whole], part, t, dev, params=where)
        elif op == "slice":
            whole, part = v(o["ins"][0]), v(o["out"])
            g.edge("extract", [whole], part, t, dev, params={k: o[k] for k in ("enc", "off", "len")})
            carried.append((whole, part))
        elif op in ("concat", "xor", "opaque"):
            ins = [secret(x, "linked input") for x in o["ins"]]
            out = made(o["out"], "derived key")
            fallback.setdefault(out, f"bytes from the step \"{o['reason']}\"")
            g.edge(op, ins, out, t, dev, params={"ins": o["ins"], "reason": o["reason"]}, opaque=op == "opaque")
            if op == "opaque":
                g.warnings.append(f'{dev} linked values with "{o["reason"]}", but KeyFall cannot repeat '
                                  "that step. Data that depends on it is shown as UNKNOWN at best.")
            off = 0
            for i, ref in enumerate(o["ins"]):
                if op == "concat":  # whoever has the joined bytes can cut them apart again
                    g.edge("extract", [out], ins[i], t, dev, params={"enc": "raw", "off": off, "len": ref[1]})
                    off += ref[1]
                elif op == "xor":  # a xor b = c also means a = b xor c
                    others = [x for j, x in enumerate(o["ins"]) if j != i] + [o["out"]]
                    g.edge("xor", ["v:" + x[0] for x in others], ins[i], t, dev,
                           params={"ins": others, "reason": o["reason"]})
        elif op == "load":
            ins = [secret(x, "a saved key file") for x in o["ins"]]
            out = v(o["out"])
            g.edge("load_key", ins, out, t, dev, params={"form": o["form"], "ins": o["ins"]})
            carried += [(ins[0], out), (out, ins[0])]
            fallback.setdefault(ins[0], "a saved key file")
        elif op == "const":
            nid = v(o["out"], "constant")
            g.public.add(nid)
            g.constants.add(nid)
            fallback.setdefault(nid, "a constant from the app's source code")
        elif op == "received":
            nid = v(o["out"])
            if o["source"] == "public":
                g.public.add(nid)
                fallback.setdefault(nid, "a public value that the app declared")
            elif o["source"] == "user":
                g.nodes[nid].kind = "passphrase"
                created.add(nid)
                g.touched.append((t, dev, nid))
                fallback[nid] = f"the secret typed by {dev}"
        elif op == "store":
            d["stores"] = True
            nid = v(o["val"])
            held = [nid] + (["p:" + o["ct"]] if o.get("ct") else [])
            if not o.get("ct"):
                loose_text.add(nid)
            g.holdings.append((t, dev, "store", o["name"], tuple(held)))
            for h in held:
                names[h][o["name"]] += 1
        elif op == "unclear":
            unclear.append((t, dev, o["name"], v(o["val"]), [x[0] for x in o["parts"]]))
        elif op == "delete":
            g.holdings.append((t, dev, "delete", o["name"], ()))
        elif op == "item":
            g.items[o["uid"]] = Item(o["uid"], o["kind"], o["name"], t, dev, o["pt"][1])
            g.node("i:" + o["uid"], "item", t, dev, o["pt"][1])
            g.items[o["uid"]].plaintexts.append("v:" + o["pt"][0])  # refined in _item_edges
            created.add("v:" + o["pt"][0])  # the app's own data, so its origin is known
        elif op == "event":
            g.events.append({"t": t, "device": dev, "kind": o["kind"], "label": o["label"], "details": o["details"]})
        elif op == "warning":
            g.warnings.append(f"{dev}: {o['text']}")

    _dh_edges(g, priv_ops, fallback)
    _kem_edges(g, kem_ops, fallback)
    for nid, where in ((f"v:{i}", w) for i, w in trace.seen.items()):
        if nid in g.nodes:
            g.traffic[nid] = where
    for _, dev, name, nid, parts in unclear:
        # Pieces that also travel in the open, such as ciphertexts a server keeps, are no mystery.
        if nid not in g.traffic and any(x not in trace.seen for x in parts):
            g.unclear.add(nid)
            g.warnings.append(f'{dev} stored "{name}" with content that looks like key material but matches nothing '
                              "KeyFall knows. If it is stolen, data of that device is shown as UNKNOWN at best.")
    _item_edges(g, sealed_items, ct_first, holds_key, used_as_secret, loose_text, ct_plain, contained)
    _unknown_origins(g, created, carried, used_as_secret)
    _unlocated_public_values(g)
    if misplaced:  # a hash of public things, such as a protocol transcript, is not really a secret
        from .engine import closure

        public = closure(g, set(g.traffic) | g.public)
        g.warnings += [text for text, nid in misplaced if nid not in public]
    texts = {p: f'the text of "{item.name}"' for item in g.items.values() for p in item.plaintexts}
    for nid, n in g.nodes.items():
        n.label = _label(g, nid, names, fallback, texts)
    for dev, d in g.devices.items():
        if d["role"] != "script" and not d["stores"] and any(x[1] == dev for x in g.touched):
            g.warnings.append(f"{dev} never called keyfall.store, so KeyFall assumes it keeps every "
                              "secret it has ever used.")
    g.warnings = list(dict.fromkeys(g.warnings))
    return g


def _dh_edges(g: Graph, dh_ops: list[dict], fallback: dict) -> None:
    """Either private key, with the other public key, gives the shared secret."""
    for o in dh_ops:
        t, dev = o["t"], o["device"]
        priv, out = "v:" + o["priv"][0], "v:" + o["out"][0]
        own, peer = "v:" + o["own_pub"][0], "v:" + o["peer_pub"][0]
        g.edge("dh", [priv, peer], out, t, dev, params={"priv": priv, "pub": peer})
        other = g.x25519.get(peer)
        if other is None:
            # The peer was not recorded. Its private key exists somewhere, so say UNKNOWN.
            other = g.node("x:" + peer[2:], "private key", t, "(not recorded)", 32)
            g.x25519[peer] = other
            fallback[other] = "the private key of a peer that was not recorded"
            g.unknown[other] = "a peer that KeyFall did not record holds this private key"
            g.edge("break_x25519", [peer], other, t, dev, needs_broken="X25519")
        g.edge("dh", [other, own], out, t, dev, params={"priv": other, "pub": own})


def _kem_edges(g: Graph, kem_ops: list[dict], fallback: dict) -> None:
    """The private key and the ciphertext give the shared secret. The public key gives nothing."""
    for o in kem_ops:
        t, dev = o["t"], o["device"]
        pub, ct, out = "v:" + o["pub"][0], "v:" + o["ct"][0], "v:" + o["out"][0]
        priv = g.kem.get(pub)
        if priv is None:
            priv = g.kem[pub] = g.node("x:" + pub[2:], "private key", t, "(not recorded)", 64)
            fallback[priv] = "the private key of a peer that was not recorded"
            g.unknown[priv] = "a peer that KeyFall did not record holds this private key"
        g.edge("decapsulate", [priv, ct], out, t, dev, params={"priv": priv, "ct": ct, "size": o["ct"][1]})


def _item_edges(g, sealed_items, ct_first, holds_key, used_as_secret, loose_text, ct_plain, contained) -> None:
    """Connect each reported item to every ciphertext that holds it."""
    for uid, item in g.items.items():
        text = item.plaintexts.pop()
        item.plaintexts = list(dict.fromkeys(sealed_items.get(uid, [])))
        for p in item.plaintexts:
            g.edge("read", [p], "i:" + uid, item.t, item.device)
        # Encrypted inside something bigger, such as a padded message. The "extract" step is there already.
        item.plaintexts += [p for p in dict.fromkeys(contained.get(uid, [])) if p not in item.plaintexts]
        # The text itself was sent in the clear, or a device keeps it as plain text.
        if text in g.traffic or text in loose_text or not item.plaintexts:
            g.edge("read", [text], "i:" + uid, item.t, item.device)
    # Encrypted data the app did not name, and that holds no key, is reported as well.
    number = 0
    holding = {p[2:] for found in contained.values() for p in found}
    for ct, o in ct_first.items():
        # Empty handshake payloads and encrypted public keys are protocol plumbing, not data.
        plumbing = not o["pt"][1] or g.nodes[ct_plain[ct]].kind == "public key"
        if plumbing or o.get("item") or ct in holding or ct in holds_key or used_as_secret.get(ct_plain[ct], ("", DATA))[1] != DATA:
            continue
        number += 1
        uid = "auto" + ct[:8]
        g.items[uid] = Item(uid, "data", f"unnamed data {number}", o["t"], o["device"], o["pt"][1], ["p:" + ct])
        g.node("i:" + uid, "item", o["t"], o["device"], o["pt"][1])
        g.edge("read", ["p:" + ct], "i:" + uid, o["t"], o["device"])
    for ct, text in ct_plain.items():
        if text in loose_text:
            g.edge("same_bytes", [text], "p:" + ct)


def _unknown_origins(g: Graph, created: set, carried: list, used: dict) -> None:
    """A secret input that nobody was seen making has an unknown origin."""
    known = set(created)
    changed = True
    while changed:  # a part cut from a value of known origin has a known origin too
        changed = False
        for whole, part in carried:
            if whole in known and part not in known:
                known.add(part)
                changed = True
    matters = g.ancestors(["i:" + uid for uid in g.items])
    for nid, (dev, how) in used.items():
        if nid in g.unclear or nid in known or nid in g.public or nid in g.traffic or g.nodes[nid].kind == "public key":
            continue
        g.unknown[nid] = f"{dev} used it as {how}, but KeyFall never saw where it came from"
        if nid in matters:
            g.warnings.append(f"UNKNOWN ORIGIN: {dev} used a value as {how}, but KeyFall never saw where it "
                              "came from. Data that depends on it is never reported as safe.")
    for uid, item in g.items.items():
        if not g.into["i:" + uid] or all(
            e.rule == "read" and not g.into[e.inputs[0]] and e.inputs[0] not in g.traffic
            for e in g.into["i:" + uid]
        ):
            g.unknown["i:" + uid] = "KeyFall never saw this data being encrypted"
            g.warnings.append(f'"{item.name}" was never seen being encrypted, so its protection is unknown.')


def _unlocated_public_values(g: Graph) -> None:
    """Ciphertexts and public keys that KeyFall did not find in the traffic.

    We must not call data safe only because we failed to spot its ciphertext (it may be split,
    compressed or sent over a channel we did not capture). So the attacker "may have" it, which
    turns NOT REACHABLE into UNKNOWN when the key is reachable. A ciphertext that a device
    reports with keyfall.store is different: we know where it is.
    """
    stored = {n for _, _, op, _, nodes in g.holdings for n in nodes}
    for d in g.decrypts.values():
        ct = d["ct"]
        if ct not in g.traffic and ct not in stored:
            g.unknown.setdefault(ct, "KeyFall did not find this ciphertext in the captured traffic")
            g.warnings.append("Some ciphertext was not found in the captured traffic. KeyFall assumes the attacker "
                              "may have it, so data with a reachable key is shown as UNKNOWN.")
    for nid, n in list(g.nodes.items()):
        if (n.kind == "public key" or (nid in g.kem_cts and nid not in stored)) and nid not in g.traffic:
            g.unknown.setdefault(nid, "this public key was not seen in the traffic, but public keys are not secret")


def _label(g: Graph, nid: str, names: dict, fallback: dict, texts: dict) -> str:
    n = g.nodes[nid]
    if nid.startswith("i:"):
        return g.items[nid[2:]].name if nid[2:] in g.items else "an item"
    if nid.startswith("p:"):
        return texts.get(nid, "the contents of an encrypted message")
    if nid in names:
        return names[nid].most_common(1)[0][0]
    return fallback.get(nid, {"ciphertext": "a ciphertext", "random": "a random value"}.get(n.kind, n.kind))
