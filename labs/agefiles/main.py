"""Alice sends files encrypted with the third-party `age` command (the pyage package).

The command runs exactly as a user would run it. It does not know about KeyFall, so nothing
is reported about what each computer keeps, and KeyFall says so.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import keyfall
from keyfall import relay
from labs.common.net import Client, Process, b64

FILES = [
    ("bob", "invoice.txt", "Invoice 118: 2,400 due on 1 March."),
    ("carol", "medical.txt", "Appointment moved to Monday, 08:15."),
    ("bob", "keys.txt", "Spare key is with the neighbour, flat 12."),
]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", default="three_files")
    p.add_argument("--options")
    p.parse_args()
    keyfall.device("script", role="script")
    server = Process("labs.common.mailbox", "mailbox")
    port, tap = relay.start(server.read()["port"])
    net = Client(port)
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder)

        def age(device: str, *args: str) -> str:
            # age also looks for keys in the home folder. Give it an empty one, so that it
            # never touches the real ~/.ssh of the person running this lab.
            env = {**os.environ, "HOME": folder, "KEYFALL_DEVICE": device}
            done = subprocess.run([sys.executable, "-m", "age.cli", *args], env=env, capture_output=True, text=True, check=True)
            return done.stdout

        try:
            public = {}
            for who in ("bob", "carol"):
                keyfall.event("step", f"{who} makes a key pair")
                keyfall.event("join", f"{who} joins", who=who)
                age(who, "generate", "-o", str(home / f"{who}.key"))
                text = (home / f"{who}.key").read_text()
                public[who] = next(w for w in text.split() if w.startswith("age1"))
            for to, name, content in FILES:
                keyfall.event("step", f"alice sends {name} to {to}")
                (home / name).write_text(content)
                age("alice", "encrypt", "-i", str(home / name), "-o", str(home / (name + ".age")), public[to])
                net.ask(op="put", message={"from": "alice", "to": to, "file": b64((home / (name + ".age")).read_bytes())})
                keyfall.event("step", f"{to} opens {name}")
                opened = age(to, "decrypt", "-i", str(home / (name + ".age")), str(home / f"{to}.key"))
                assert opened == content
            keyfall.event("step", "End of the run")
        finally:
            if tap:
                tap.terminate()
                tap.wait()
            server.stop()


if __name__ == "__main__":
    main()
