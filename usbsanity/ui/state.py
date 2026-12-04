"""What the on-screen UI shows, as plain Python (M8).

The daemon streams events; this turns them into the set of alert cards a
person should be looking at right now, and nothing else. It has no Qt in it:
the PyQt window (`ui.qt`) only renders an `AlertStore`, which is what lets
every rule about when a card appears, changes or goes away be tested without
a display.

The rules:

- a device gets a card when something about it needs a person: an
  assessment, report or decision of block / prompt / inspect;
- an ALLOW decision or an unplug removes the card -- the device is resolved;
- only a held (PROMPT) device offers Allow / Block, since only then do they
  mean something;
- a storage report that found a USB shortcut worm offers "Clean virus", and
  the card then follows the clean through to the rescan;
- a decision carries no findings of its own, so it never wipes the findings
  the report that led to it put on the card.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

SHOWN = ("block", "prompt", "inspect")
MAX_FINDINGS = 6


@dataclass(slots=True)
class Alert:
    devpath: str
    label: str = "USB device"
    vidpid: str = ""
    verdict: str = "prompt"
    score: int = 0
    reason: str = ""
    findings: list[str] = field(default_factory=list)
    finding_details: list[str] = field(default_factory=list)   # tooltips
    transcript: str = ""
    shortcuts: list[str] = field(default_factory=list)
    actionable: bool = True       # held: allow/block mean something
    cleanable: bool = False       # a shortcut worm the daemon can remove
    status: str = ""              # progress of a clean, or a note
    updated: float = field(default_factory=time.time)


def _findings(payload: dict) -> tuple[list[str], list[str]]:
    items = payload.get("findings") or []
    titles, details = [], []
    for f in items:
        if isinstance(f, dict):
            titles.append(str(f.get("title") or f.get("id") or ""))
            details.append(str(f.get("detail") or ""))
        else:
            titles.append(str(f))
            details.append("")
    return titles, details


def _shortcuts(payload: dict) -> list[str]:
    return [f"{s.get('chord', '?')} → {s.get('action', '?')}"
            for s in (payload.get("shortcuts") or []) if isinstance(s, dict)]


class AlertStore:
    """The cards, keyed by port, in the order they first appeared."""

    def __init__(self) -> None:
        self.alerts: "OrderedDict[str, Alert]" = OrderedDict()

    def __len__(self) -> int:
        return len(self.alerts)

    def get(self, devpath: str) -> Alert | None:
        return self.alerts.get(devpath)

    # -- mutations ------------------------------------------------------------
    def upsert(self, devpath: str, **fields: Any) -> Alert:
        alert = self.alerts.get(devpath)
        if alert is None:
            alert = self.alerts[devpath] = Alert(devpath=devpath)
        for k, v in fields.items():
            setattr(alert, k, v)
        alert.updated = time.time()
        return alert

    def drop(self, devpath: str) -> bool:
        return self.alerts.pop(devpath, None) is not None

    def clear(self) -> None:
        self.alerts.clear()

    def _from_device(self, p: dict) -> dict[str, Any]:
        """Card fields from a payload -- only the ones it actually carries.

        A decision has no score and no findings; letting it write 0 and []
        would erase what the report before it established.
        """
        from .registry import device_of
        d = device_of(p)
        fields: dict[str, Any] = {"label": d.get("label") or "USB device",
                                  "vidpid": d.get("vid_pid") or "",
                                  "verdict": p.get("verdict") or "prompt",
                                  "reason": p.get("reason") or ""}
        if isinstance(p.get("score"), int):
            fields["score"] = p["score"]
        if p.get("findings"):
            fields["findings"], fields["finding_details"] = _findings(p)
        return fields

    # -- the stream ------------------------------------------------------------
    def handle(self, msg: dict) -> bool:
        """Apply one message from the daemon. True if the cards changed."""
        kind = msg.get("type")
        if kind == "snapshot":
            changed = False
            for h in msg.get("held") or []:
                if not h.get("devpath"):
                    continue
                self.upsert(h["devpath"], label=h.get("label") or "USB device",
                            vidpid=h.get("vid_pid") or "", verdict="prompt",
                            reason=h.get("reason") or "", actionable=True)
                changed = True
            # Replay the backlog so a UI that connected late still rebuilds
            # full cards and honours decisions that already resolved a device.
            for recent in msg.get("recent") or []:
                changed = self.handle(recent) or changed
            return changed
        if kind != "event":
            return False

        topic = msg.get("topic", "")
        p = msg.get("payload") or {}
        if not isinstance(p, dict):
            return False
        from .registry import device_of
        devpath = device_of(p).get("devpath") or ""
        if not devpath:
            return False

        if topic == "device.removed":
            return self.drop(devpath)

        if topic == "policy.decision":
            if p.get("verdict") == "allow":
                return self.drop(devpath)
            fields = self._from_device(p)
            fields["actionable"] = p.get("verdict") == "prompt"
            self.upsert(devpath, **fields)
            return True

        if topic in ("sandbox.report", "sandbox.storage"):
            fields = self._from_device(p)
            fields["transcript"] = p.get("transcript") or ""
            fields["shortcuts"] = _shortcuts(p)
            fields["actionable"] = p.get("verdict") == "prompt"
            if topic == "sandbox.storage":
                cleanable = bool(p.get("cleanable"))
                fields["cleanable"] = cleanable
                fields["status"] = ("USB shortcut virus found. Clean it to remove the "
                                    "virus and keep your files." if cleanable else "")
                if p.get("verdict") == "allow":
                    return self.drop(devpath)
            self.upsert(devpath, **fields)
            return True

        if topic == "sandbox.cleaned":
            if p.get("ok"):
                where = f" ({p['quarantine']})" if p.get("quarantine") else ""
                status = (f"Virus removed: {p.get('moved', 0)} file(s) moved to "
                          f"quarantine{where}. Rescanning…")
            else:
                why = p.get("error") or f"{p.get('failed', 0)} file(s) could not be moved"
                status = f"Cleaning failed: {why}. Rescanning…"
            self.upsert(devpath, cleanable=False, status=status)
            return True

        if topic == "device.analyzed" and p.get("verdict") in SHOWN:
            fields = self._from_device(p)
            fields["actionable"] = p.get("verdict") == "prompt"
            self.upsert(devpath, **fields)
            return True
        return False

    # -- what the user did -------------------------------------------------------
    def decided(self, devpath: str) -> None:
        """Allow/Block clicked: optimistic -- the daemon confirms by what it
        streams next, and a refusal comes back as an error message."""
        self.drop(devpath)

    def cleaning(self, devpath: str) -> None:
        """Clean clicked: not dropped -- the card follows the clean through
        to the rescan, which removes it if the drive comes back clean."""
        if devpath in self.alerts:
            self.upsert(devpath, cleanable=False,
                        status="Cleaning… moving the virus to quarantine")
