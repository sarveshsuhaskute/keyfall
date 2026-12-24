"""A sensor sends readings to a gateway over the third-party Noise library, in three sessions."""

from __future__ import annotations

import argparse
import json

import keyfall
from keyfall import relay
from labs.common.net import Process

SESSIONS = [
    ["Room 2: 21 degrees.", "Door opened at 08:14."],
    ["Room 2: 24 degrees.", "Water meter reads 4471."],
    ["Alarm disarmed by card 0093.", "Room 2: 19 degrees."],
]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", choices=["readings"], default="readings")
    p.add_argument("--options", type=json.loads, default={"pattern": "N"})
    pattern = p.parse_args().options["pattern"]
    keyfall.device("script", role="script")
    server = Process("labs.common.mailbox", "mailbox")
    port, tap = relay.start(server.read()["port"])
    peers: dict[str, Process] = {}
    number = 0
    try:
        keyfall.event("step", "Both make a long-term key")
        for name in ("sensor", "gateway"):
            peers[name] = Process("labs.noise.peer", name, str(port), pattern)
            peers[name].read()
            keyfall.event("join", f"{name} joins", who=name)
        sensor, gateway = peers["sensor"], peers["gateway"]
        known = None
        if pattern == "N":  # one-way: the sensor must know the gateway's key in advance
            gateway.do("announce")
            known = sensor.do("learn")["pub"]
        for n, messages in enumerate(SESSIONS, 1):
            keyfall.event("step", f"Session {n}: handshake")
            sensor.do("begin", initiator=True, peer_pub=known)
            gateway.do("begin", initiator=False)
            turns = [(sensor, gateway)] if pattern == "N" else [(sensor, gateway), (gateway, sensor), (sensor, gateway)]
            for writer, reader in turns:
                writer.do("write")
                reader.do("read")
            for text in messages:
                number += 1
                keyfall.event("step", f"sensor sends reading {number}")
                sensor.do("send", text=text, name=f"Reading {number}")
                gateway.do("receive")
            keyfall.event("step", f"Session {n}: closed")
            sensor.do("close")
            gateway.do("close")
        keyfall.event("step", "End of the run")
    finally:
        for proc in peers.values():
            proc.stop()
        if tap:
            tap.terminate()
            tap.wait()
        server.stop()


if __name__ == "__main__":
    main()
