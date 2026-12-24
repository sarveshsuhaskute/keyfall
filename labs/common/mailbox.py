"""A tiny server that keeps messages in order. Used by the runs of third-party software."""

from __future__ import annotations

import keyfall
from labs.common.net import serve

messages: list[dict] = []


def handle(req: dict) -> dict:
    if req["op"] == "put":
        messages.append(req["message"])
    return {"messages": messages[req.get("since", len(messages)):]}


if __name__ == "__main__":
    keyfall.device("mailbox", role="server")
    serve(handle)
