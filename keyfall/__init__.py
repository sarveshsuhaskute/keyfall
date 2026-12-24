"""KeyFall: what can an attacker read if this secret is stolen right now?

This file is the small optional API an app may call. Every function does nothing
when the app is started normally, so an app can keep these calls in place.
"""

from __future__ import annotations

from typing import Any, Iterable

__version__ = "1.0.0"
__all__ = ["device", "store", "delete", "received", "link", "item", "event", "active"]


def _rec():
    # Imported lazily so that `import keyfall` stays cheap inside apps.
    from . import recorder

    return recorder.current()


def active() -> bool:
    """True when the app was started by `keyfall run`."""
    return _rec() is not None


def device(name: str, role: str = "phone") -> None:
    """Name the device this process stands for. role is "phone" or "server"."""
    if r := _rec():
        r.set_device(name, role)


def store(name: str, value: Any) -> None:
    """The device now holds `value` under `name`. The same name again overwrites it."""
    if r := _rec():
        r.store(name, value)


def delete(name: str) -> None:
    """The device no longer holds the value called `name`."""
    if r := _rec():
        r.delete(name)


def received(value: Any, source: str = "network") -> None:
    """Say where a value came from when the library cannot see it.

    source="network": it arrived from a peer. If nobody recorded making it, it stays UNKNOWN.
    source="user":    a secret typed by the user, such as a passphrase (assumed not guessable).
    source="public":  not a secret, so the attacker is assumed to know it.
    """
    if source not in ("network", "user", "public"):
        raise ValueError('source must be "network", "user" or "public"')
    if r := _rec():
        r.received(value, source)


def link(inputs: Iterable[Any], output: Any, reason: str) -> None:
    """Tell KeyFall that `output` was made from all of `inputs`.

    Use it for steps outside the crypto library, such as joining or slicing bytes.
    """
    if r := _rec():
        r.link(list(inputs), output, reason)


def item(value: Any, kind: str = "message", name: str | None = None) -> None:
    """Name a piece of data to report on, before it is encrypted (message, file, backup...)."""
    if r := _rec():
        r.item(value, kind, name)


def event(kind: str, label: str = "", **details: Any) -> None:
    """Put a marker on the timeline, such as "join", "remove", "key_change" or "step"."""
    if r := _rec():
        r.event(kind, label, details)
