"""Alice and Bob chat with the third-party DoubleRatchet package."""

from __future__ import annotations

import argparse

import keyfall
from keyfall import relay
from labs.common.net import Process

CHAT = [
    ("alice", "Are you home on Saturday?"),
    ("bob", "Yes, all day. Why?"),
    ("alice", "I have your birthday present."),
    ("alice", "The parcel box code is 7152."),
    ("bob", "Great, I will leave the gate open."),
    ("bob", "Ring twice, the bell is weak."),
    ("alice", "Will do. Arriving at four."),
    ("bob", "See you then."),
    ("alice", "Change the box code afterwards."),
    ("bob", "Done, the new code is 2946."),
]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", default="two_friends")
    p.add_argument("--options")
    p.parse_args()
    keyfall.device("script", role="script")
    server = Process("labs.common.mailbox", "mailbox")
    port, tap = relay.start(server.read()["port"])
    users: dict[str, Process] = {}
    try:
        keyfall.event("step", "Both publish a first key")
        for n in ("alice", "bob"):
            users[n] = Process("labs.ratchet.client", n, str(port))
            users[n].read()
            users[n].do("hello")
            keyfall.event("join", f"{n} joins", who=n)
        for number, (who, text) in enumerate(CHAT, 1):
            keyfall.event("step", f"{who} sends message {number}")
            users[who].do("say", text=text, name=f"Message {number} from {who}")
            users["bob" if who == "alice" else "alice"].do("read")
        keyfall.event("step", "End of the run")
    finally:
        for u in users.values():
            u.stop()
        if tap:
            tap.terminate()
            tap.wait()
        server.stop()


if __name__ == "__main__":
    main()
