"""Logging setup.

Two sinks: a human-readable console stream, and an append-only JSON Lines file
that M9 (forensics) reads back to rebuild an incident timeline. Every log call
anywhere in the codebase goes through `get_logger`.
"""

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

_JSON_SINK: Path | None = None

LEVEL_COLORS = {
    "DEBUG": "\033[38;5;245m",
    "INFO": "\033[38;5;117m",
    "WARNING": "\033[38;5;215m",
    "ERROR": "\033[38;5;210m",
    "CRITICAL": "\033[38;5;211m",
}
RESET = "\033[0m"


class ConsoleFormatter(logging.Formatter):
    def __init__(self, color: bool) -> None:
        super().__init__()
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        ts = time.strftime("%H:%M:%S", time.localtime(record.created))
        name = record.name.replace("usbsanity.", "")
        level = record.levelname
        if self.color:
            tint = LEVEL_COLORS.get(level, "")
            level = f"{tint}{level:<8}{RESET}"
            name = f"\033[38;5;245m{name}{RESET}"
        else:
            level = f"{level:<8}"
        msg = record.getMessage()
        if record.exc_info:
            msg += "\n" + self.formatException(record.exc_info)
        return f"{ts} {level} {name}  {msg}"


def setup(level: str = "INFO", json_path: Path | None = None) -> None:
    """Configure the root `usbsanity` logger. Call once, at startup."""
    global _JSON_SINK
    _JSON_SINK = json_path
    if json_path:
        json_path.parent.mkdir(parents=True, exist_ok=True)

    root = logging.getLogger("usbsanity")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(ConsoleFormatter(color=sys.stderr.isatty()))
    root.addHandler(handler)
    root.propagate = False


def audit_log_path(directory: Path | None = None) -> Path | None:
    """Where the forensic trail goes, or None when it cannot be written.

    `mkdir(exist_ok=True)` succeeds for an unprivileged user when the
    directory already exists, so writability is checked separately -- else
    every audit() call would fail one by one instead of being skipped once.
    """
    from .config import LOG_DIR

    directory = directory or LOG_DIR
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    path = directory / "events.jsonl"
    if path.exists():
        return path if os.access(path, os.W_OK) else None
    return path if os.access(directory, os.W_OK) else None


def setup_audited(level: str = "INFO", directory: Path | None = None) -> Path | None:
    """`setup` plus, where permitted, the JSON audit trail M9 reads.

    Every entry point that touches a real device goes through here. `watch`
    -- which is what the systemd unit runs -- once called `setup` directly,
    and so the service never wrote a single line of evidence.
    """
    json_path = audit_log_path(directory)
    setup(level, json_path)
    return json_path


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"usbsanity.{name}")


def finding_records(findings: Any) -> list[dict[str, Any]]:
    """Findings, compacted for the audit trail.

    The trail used to keep only the ids, which left an incident report able
    to say `hid.storage_composite` but not what that means or which ATT&CK
    technique it maps to. The detail text is left out: it can quote device
    strings, and the title, severity and weight are what a report needs.
    """
    return [{"id": f.id, "title": f.title, "severity": str(f.severity),
             "weight": f.weight, "attack": list(f.attack)} for f in findings]


def audit(event: str, **fields: Any) -> None:
    """Append one structured record to the forensic log.

    Deliberately separate from `get_logger`: the console log is for the
    operator, this is the evidence trail. It never raises -- a full disk must
    not take the daemon down.
    """
    record = {"ts": time.time(), "event": event, **fields}
    if _JSON_SINK is None:
        return
    try:
        with _JSON_SINK.open("a") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except OSError as exc:  # pragma: no cover - disk/permission failure
        get_logger("core.log").warning("audit write failed: %s", exc)
