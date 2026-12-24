"""A localhost relay that copies every message. This is the eavesdropper's view.

It forwards bytes unchanged and saves them. Lines are treated as separate messages, which
suits JSON-lines protocols; anything else is saved in the chunks it arrives in.

The relay stands for a malicious server or network relay that sees the app-level ciphertext.
On the real internet TLS would hide this from a person on the same Wi-Fi, but not from the
operator of the server. So in lab runs the traffic also goes through a real TLS 1.3 tunnel,
and a second copy is taken on the outside of it:

    client -> [TLS start] -> WIRE TAP -> [TLS end] -> APP TAP -> server

    wire.jsonl     what a listener on the network sees: TLS records
    capture.jsonl  what the server or relay operator sees: the app's own messages
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"  # never listen on a public address
WIRE = "wire.jsonl"


async def _pump(reader, writer, direction: str, conn: int, save) -> None:
    pending = b""
    try:
        while chunk := await reader.read(1 << 16):
            pending += chunk
            # Save whole lines before forwarding, so a message is always captured
            # before its receiver can react to it.
            while (nl := pending.find(b"\n")) >= 0:
                save(conn, direction, pending[: nl + 1])
                pending = pending[nl + 1:]
            if len(pending) > 1 << 22:
                save(conn, direction, pending)
                pending = b""
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        if pending:
            save(conn, direction, pending)
        try:
            writer.close()
        except RuntimeError:
            pass


def recorder(path: str):
    """A function that writes each piece of traffic to `path`."""
    out = open(path, "a", buffering=1)
    count = 0

    def save(conn: int, direction: str, raw: bytes) -> None:
        nonlocal count
        count += 1
        out.write(json.dumps({"n": count, "t": time.time_ns(), "conn": conn, "dir": direction,
                              "raw": base64.b64encode(raw).decode()}) + "\n")

    return save


async def _raw_pump(reader, writer, direction: str, conn: int, save) -> None:
    """Forward bytes as they arrive. Used where lines mean nothing, such as inside TLS."""
    try:
        while chunk := await reader.read(1 << 16):
            if save:
                save(conn, direction, chunk)
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except RuntimeError:
            pass


async def forward(target: int, pump, save, listen: int = 0, tls_in=None, tls_out=None):
    """Listen locally and pass every connection on to `target`. Returns (server, port)."""
    conns = 0

    async def handle(reader, writer) -> None:
        nonlocal conns
        conns += 1
        conn = conns
        try:
            up_r, up_w = await asyncio.open_connection(HOST, target, limit=1 << 22, ssl=tls_out)
        except (OSError, ssl.SSLError):
            writer.close()
            return
        await asyncio.gather(pump(reader, up_w, "to_server", conn, save),
                             pump(up_r, writer, "to_client", conn, save))

    server = await asyncio.start_server(handle, HOST, listen, limit=1 << 22, ssl=tls_in)
    return server, server.sockets[0].getsockname()[1]


def tls_contexts() -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """A fresh self-signed certificate for this run. The client trusts exactly this one."""
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KeyFall lab")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with tempfile.TemporaryDirectory() as folder:  # the ssl module can only read from files
        crt, pkey = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
        with open(crt, "wb") as f:
            f.write(pem)
        with os.fdopen(os.open(pkey, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        server.load_cert_chain(crt, pkey)
    client.load_verify_locations(cadata=pem.decode())
    server.minimum_version = client.minimum_version = ssl.TLSVersion.TLSv1_3
    return server, client


async def serve(listen: int, target: int, path: str, wire: str | None = None) -> None:
    servers = []
    app, port = await forward(target, _pump, recorder(path), listen if not wire else 0)
    servers.append(app)
    if wire:
        server_tls, client_tls = tls_contexts()
        end, end_port = await forward(port, _raw_pump, None, tls_in=server_tls)
        tap, tap_port = await forward(end_port, _raw_pump, recorder(wire))
        start_, port = await forward(tap_port, _raw_pump, None, listen, tls_out=client_tls)
        servers += [end, tap, start_]
    print(json.dumps({"port": port}), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


def start(target_port: int) -> tuple[int, subprocess.Popen | None]:
    """Put a relay in front of a local server. Returns the port clients should use.

    Outside `keyfall run` no relay is started and the server's own port is returned.
    """
    path = os.environ.get("KEYFALL_CAPTURE")
    if not path:
        return target_port, None
    env = {k: v for k, v in os.environ.items() if not k.startswith("KEYFALL_")}
    env["PYTHONPATH"] = os.environ.get("KEYFALL_ROOT", "")
    proc = subprocess.Popen(
        [sys.executable, "-m", "keyfall.relay", "--listen", "0", "--target", str(target_port), "--out", path,
         "--wire", os.path.join(os.path.dirname(path), WIRE)], stdout=subprocess.PIPE, env=env, text=True)
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("the relay did not start")
    return json.loads(line)["port"], proc


def main() -> None:
    p = argparse.ArgumentParser(description="Localhost relay that saves all traffic")
    p.add_argument("--listen", type=int, required=True)
    p.add_argument("--target", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--wire", help="also tunnel through TLS 1.3 and save what the network sees")
    a = p.parse_args()
    try:
        asyncio.run(serve(a.listen, a.target, a.out, a.wire))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
