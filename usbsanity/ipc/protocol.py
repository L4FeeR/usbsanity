"""The wire between the root daemon and the user's on-screen UI (M8).

The daemon runs as root and owns every decision; the UI runs in the user's
graphical session and owns nothing -- it shows what the daemon is doing and
sends the two commands a person can give, allow and block. So the protocol is
deliberately lopsided:

  daemon -> UI   a stream of events, each a JSON object on its own line:
                 the snapshot of what is held right now, then every
                 assessment, cage report, storage report and decision as it
                 happens. This is the only way the UI learns anything.

  UI -> daemon   short commands, one JSON object per line:
                 {"cmd": "allow"|"block", "devpath": "4-2"} to decide a held
                 device, {"cmd": "clean", "devpath": "4-2"} to remove a shortcut
                 worm from a drive the scan blocked, {"cmd": "scan", "devpath":
                 "4-2"} to read a drive's files now, {"cmd": "snapshot"} to ask
                 for the current state again. Nothing else is accepted, and the server checks the
                 peer's uid before it acts on any of it.

Newline-delimited JSON, not a framed binary protocol, because the payloads are
already the dicts every model produces with `to_dict()` and the stream is
small and human-readable -- `socat - UNIX:/run/usbsanity/usbsanity.sock` is a
working client, which is exactly what you want when a UI misbehaves.
"""

import json
from typing import Any

# -- message types, daemon -> UI --------------------------------------------
HELLO = "hello"        # first line: protocol version and server identity
SNAPSHOT = "snapshot"  # the full current picture: everything held right now
EVENT = "event"        # one thing happened: an assessment, report or decision
ERROR = "error"        # a command was refused, with a reason

# -- command names, UI -> daemon --------------------------------------------
CMD_ALLOW = "allow"
CMD_BLOCK = "block"
CMD_SNAPSHOT = "snapshot"
CMD_CLEAN = "clean"
CMD_SCAN = "scan"
COMMANDS = frozenset({CMD_ALLOW, CMD_BLOCK, CMD_SNAPSHOT, CMD_CLEAN, CMD_SCAN})

PROTOCOL_VERSION = 1
# A command line longer than this is not a command we wrote; drop it unread
# rather than buffer an unbounded line from a peer that should know better.
MAX_COMMAND_BYTES = 4096


def dumps(message: dict[str, Any]) -> bytes:
    """One message as a single newline-terminated UTF-8 line.

    `default=str` so a stray non-JSON value (a Path, an Enum that slipped
    through) degrades to its text instead of taking the stream down.
    """
    return (json.dumps(message, default=str, separators=(",", ":")) + "\n").encode()


def loads(line: str | bytes) -> dict[str, Any]:
    """Parse one line. Raises ValueError on anything that is not a JSON object."""
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


def _payload_dict(payload: Any) -> Any:
    """Serialize a bus payload for the wire.

    Every type that crosses a module boundary already knows how to render
    itself (`to_dict`); this just reaches for that, and falls back to a string
    for the handful of primitives (a bare `UsbDevice` on removal is covered by
    its own `to_dict`, a keystroke by its).
    """
    to_dict = getattr(payload, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    if isinstance(payload, (str, int, float, bool)) or payload is None:
        return payload
    return str(payload)


def event(topic: str, payload: Any, ts: float | None = None) -> dict[str, Any]:
    """Wrap one bus event for the stream. `ts` is when it happened, so a UI
    that replays the backlog shows real times, not when it connected."""
    msg = {"type": EVENT, "topic": topic, "payload": _payload_dict(payload)}
    if ts is not None:
        msg["ts"] = ts
    return msg


def snapshot(held: list[dict[str, Any]], recent: list[dict[str, Any]],
             devices: list[dict[str, Any]] | None = None,
             daemon: dict[str, Any] | None = None) -> dict[str, Any]:
    """The picture a UI gets the moment it connects: what is held now, every
    device on the bus (`devices`, for the dashboard's inventory), how the
    daemon is running, and the last few things that happened so a
    late-arriving UI is not blank."""
    return {"type": SNAPSHOT, "held": held, "recent": recent,
            "devices": devices or [], "daemon": daemon or {}}


def hello() -> dict[str, Any]:
    return {"type": HELLO, "protocol": PROTOCOL_VERSION, "app": "usbsanity"}


def error(reason: str, **extra: Any) -> dict[str, Any]:
    return {"type": ERROR, "reason": reason, **extra}


def command(cmd: str, devpath: str = "") -> dict[str, Any]:
    return {"cmd": cmd, "devpath": devpath}


def parse_command(line: str | bytes) -> dict[str, Any] | None:
    """A UI->daemon command line, validated. None if it is not a command we
    will act on -- unknown verb, missing devpath, or simply not JSON."""
    try:
        obj = loads(line)
    except ValueError:
        return None
    cmd = obj.get("cmd")
    if cmd not in COMMANDS:
        return None
    if cmd in (CMD_ALLOW, CMD_BLOCK, CMD_CLEAN, CMD_SCAN) and not obj.get("devpath"):
        return None
    return {"cmd": cmd, "devpath": obj.get("devpath", "")}
