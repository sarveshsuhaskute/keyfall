"""Writes the wire capture as a .pcap file that Wireshark and tcpdump can open.

The bytes are the real TLS bytes that crossed the tap. The IP and TCP headers around them are
made by KeyFall, because capturing real packets needs admin rights. So this is a
reconstruction, not a packet capture.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .traffic import read_capture

SEGMENT = 1400
ADDRESS = bytes([127, 0, 0, 1])
SYN, ACK, PSH = 0x02, 0x10, 0x08


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _packet(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    pseudo = ADDRESS + ADDRESS + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", _checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, ADDRESS, ADDRESS)
    return ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:] + tcp


def to_pcap(wire_file: Path) -> bytes:
    chunks = read_capture(wire_file)
    if not chunks:
        raise FileNotFoundError("This run has no network capture. Record it again.")
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)]  # 101: raw IP packets

    def add(t: int, packet: bytes) -> None:
        out.append(struct.pack("<IIII", t // 10**9, t % 10**9 // 1000, len(packet), len(packet)) + packet)

    state: dict[int, dict[str, int]] = {}
    for c in chunks:
        client, server = 49152 + c["conn"], 443
        if c["conn"] not in state:
            state[c["conn"]] = {"to_server": 1001, "to_client": 5001}
            add(c["t"], _packet(client, server, 1000, 0, SYN, b""))
            add(c["t"], _packet(server, client, 5000, 1001, SYN | ACK, b""))
            add(c["t"], _packet(client, server, 1001, 5001, ACK, b""))
        seq = state[c["conn"]]
        up = c["dir"] == "to_server"
        other = "to_client" if up else "to_server"
        for at in range(0, len(c["raw"]), SEGMENT):
            part = c["raw"][at: at + SEGMENT]
            add(c["t"], _packet(client if up else server, server if up else client, seq[c["dir"]], seq[other],
                                PSH | ACK, part))
            seq[c["dir"]] += len(part)
    return b"".join(out)
