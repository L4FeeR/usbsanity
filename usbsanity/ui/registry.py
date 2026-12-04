"""Everything the dashboard knows, as plain Python (M8).

`AlertStore` (ui.state) answers "what needs a person right now". This
answers the rest: which devices are on the bus and what each one is, what
every stage concluded about it, what happened to it and when, and the
running counts the dashboard's tiles show. No Qt here either, so it is all
tested without a display; the window only renders it.
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

MAX_ACTIVITY = 1000
MAX_HISTORY = 200

# Severity of an activity line: how the activity views colour it.
OK, INFO, WARN, BAD = "ok", "info", "warn", "bad"

STATE_LABEL = {
    "authorized": "Allowed", "blocked": "Blocked", "held": "Waiting for you",
    "inspecting": "Inspecting", "analyzed": "Analyzed", "detected": "Detected",
    "observed": "Observed (not enforced)", "cleaning": "Cleaning", "removed": "Unplugged",
}
STATE_FOR_VERDICT = {"allow": "authorized", "block": "blocked",
                     "prompt": "held", "inspect": "inspecting"}


@dataclass(slots=True)
class Activity:
    ts: float
    devpath: str
    device: str
    kind: str          # the stream topic, e.g. "policy.decision"
    text: str
    level: str = INFO


@dataclass(slots=True)
class DeviceInfo:
    devpath: str
    device: dict[str, Any] = field(default_factory=dict)    # UsbDevice.to_dict()
    state: str = "detected"
    connected: bool = True
    verdict: str = ""
    score: int | None = None
    reason: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)   # analyzer
    decision: dict[str, Any] | None = None
    sandbox: dict[str, Any] | None = None        # keystroke cage report
    storage: dict[str, Any] | None = None        # drive scan report
    cleaned: dict[str, Any] | None = None
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    history: deque = field(default_factory=lambda: deque(maxlen=MAX_HISTORY))

    # -- convenient reads for the views -------------------------------------
    @property
    def label(self) -> str:
        return self.device.get("label") or self.device.get("vid_pid") or "USB device"

    @property
    def vid_pid(self) -> str:
        return self.device.get("vid_pid", "")

    @property
    def kind(self) -> str:
        """What the device declares itself to be, in a few words."""
        return self.device.get("class_summary") or "—"

    @property
    def state_label(self) -> str:
        return STATE_LABEL.get(self.state, self.state.capitalize())

    @property
    def all_findings(self) -> list[dict[str, Any]]:
        """Every finding from every stage, tagged with the stage."""
        out = [dict(f, stage="Descriptors") for f in self.findings]
        for stage, report in (("Keystroke cage", self.sandbox), ("Drive scan", self.storage)):
            for f in (report or {}).get("findings") or []:
                out.append(dict(f, stage=stage))
        return out

    @property
    def is_drive(self) -> bool:
        """Storage and nothing that can type: what Scan drive applies to."""
        kinds = self.kind
        return "Mass Storage" in kinds and "HID" not in kinds

    @property
    def cleanable(self) -> bool:
        return bool((self.storage or {}).get("cleanable")) and self.state != "cleaning"


def device_of(p: dict) -> dict:
    """The device a payload is about. Detect / profile / unplug events carry
    the device itself; reports and decisions wrap it as `device`."""
    if isinstance(p.get("device"), dict):
        return p["device"]
    return p if "devpath" in p else {}


def _label(p: dict) -> str:
    d = device_of(p)
    return d.get("label") or d.get("vid_pid") or "USB device"


class DeviceRegistry:
    def __init__(self) -> None:
        self.devices: "OrderedDict[str, DeviceInfo]" = OrderedDict()
        self.activity: deque[Activity] = deque(maxlen=MAX_ACTIVITY)
        self.daemon: dict[str, Any] = {}
        self.threats = 0              # devices blocked this session
        self.inspected = 0            # sandbox runs this session
        self.cleaned = 0              # drives disinfected this session
        self._threat_seen: set[str] = set()

    # -- reads ---------------------------------------------------------------------
    def get(self, devpath: str) -> DeviceInfo | None:
        return self.devices.get(devpath)

    def connected(self) -> list[DeviceInfo]:
        return [d for d in self.devices.values() if d.connected]

    def counts(self) -> dict[str, int]:
        live = self.connected()
        return {"connected": len(live),
                "blocked": sum(d.state == "blocked" for d in live),
                "held": sum(d.state == "held" for d in live),
                "threats": self.threats, "inspected": self.inspected,
                "cleaned": self.cleaned}

    # -- writes --------------------------------------------------------------------
    def clear(self) -> None:
        """Before a fresh snapshot: devices are rebuilt from it. The activity
        log is kept -- it is history, and the backlog replay de-duplicates."""
        self.devices.clear()

    def _device(self, p: dict, ts: float) -> DeviceInfo | None:
        dev = device_of(p)
        devpath = dev.get("devpath")
        if not devpath:
            return None
        info = self.devices.get(devpath)
        # Same port, different device (different syspath or uid): a new entry.
        if info is not None and dev.get("uid") and info.device.get("uid") \
                and dev["uid"] != info.device["uid"] and not info.connected:
            info = None
        if info is None:
            info = self.devices[devpath] = DeviceInfo(devpath=devpath, first_seen=ts)
        merged = dict(info.device)
        merged.update({k: v for k, v in dev.items() if v not in (None, "", [])})
        info.device = merged
        info.last_seen = ts
        return info

    def _log(self, info: DeviceInfo | None, ts: float, kind: str, text: str,
             level: str = INFO) -> None:
        if not text:
            return
        act = Activity(ts=ts, devpath=info.devpath if info else "",
                       device=info.label if info else "", kind=kind, text=text,
                       level=level)
        # The snapshot's backlog replays events a reconnecting UI already has.
        for prev in list(self.activity)[-50:]:
            if (prev.ts, prev.devpath, prev.kind, prev.text) == \
                    (act.ts, act.devpath, act.kind, act.text):
                return
        self.activity.append(act)
        if info is not None:
            info.history.append(act)

    def handle(self, msg: dict, now: float | None = None) -> bool:
        """Apply one message from the daemon. True if anything changed."""
        kind = msg.get("type")
        if kind == "snapshot":
            self.daemon = dict(msg.get("daemon") or {})
            for row in msg.get("devices") or []:
                info = self._device(row, now or time.time())
                if info is None:
                    continue
                info.connected = True
                info.state = row.get("state") or info.state
                for key in ("verdict", "reason", "decision", "sandbox", "storage"):
                    if row.get(key):
                        setattr(info, key, row[key])
                if isinstance(row.get("score"), int):
                    info.score = row["score"]
                if row.get("findings"):
                    info.findings = list(row["findings"])
                if row.get("first_seen"):
                    info.first_seen = row["first_seen"]
            for recent in msg.get("recent") or []:
                self.handle(recent)
            return True
        if kind != "event":
            return False

        topic = msg.get("topic", "")
        p = msg.get("payload")
        if not isinstance(p, dict):
            return False
        ts = msg.get("ts") or now or time.time()
        info = self._device(p, ts)
        if info is None:
            return False
        name = _label(p)

        if topic == "device.detected":
            info.connected = True
            info.state = "authorized" if p.get("authorized") else "detected"
            self._log(info, ts, topic, f"Plugged in on port {info.devpath} "
                                       f"({info.vid_pid})", INFO)
        elif topic == "device.profiled":
            info.connected = True
            what = p.get("class_summary") or "nothing declared"
            err = f" — could not read: {p['profile_error']}" if p.get("profile_error") else ""
            self._log(info, ts, topic, f"Declares: {what}{err}", WARN if err else INFO)
        elif topic == "device.analyzed":
            info.verdict = p.get("verdict") or ""
            info.score = p.get("score") if isinstance(p.get("score"), int) else info.score
            info.reason = p.get("reason") or ""
            info.findings = list(p.get("findings") or [])
            if info.state in ("detected", "analyzed"):
                info.state = "analyzed"
            level = BAD if info.verdict == "block" else WARN if info.verdict in (
                "prompt", "inspect") else OK
            self._log(info, ts, topic, f"Risk {info.score}/100 — {info.verdict.upper()}: "
                                       f"{info.reason}", level)
        elif topic == "policy.decision":
            verdict = p.get("verdict") or ""
            info.decision = {k: p.get(k) for k in ("verdict", "reason", "stage", "source",
                                                   "enforced")}
            info.state = STATE_FOR_VERDICT.get(verdict, info.state)
            if p.get("enforced") is False:
                info.state = "observed"
            if verdict == "block" and info.devpath not in self._threat_seen:
                self._threat_seen.add(info.devpath)
                self.threats += 1
            level = {"block": BAD, "prompt": WARN, "inspect": WARN}.get(verdict, OK)
            by = f" by {p['source']}" if p.get("source") else ""
            self._log(info, ts, topic, f"{verdict.upper()}{by}: {p.get('reason') or ''}",
                      level)
        elif topic == "sandbox.report":
            info.sandbox = {k: v for k, v in p.items() if k != "device"}
            self.inspected += 1
            if isinstance(p.get("score"), int):
                info.score = max(info.score or 0, p["score"])
            n = len(p.get("keystrokes") or [])
            level = BAD if p.get("verdict") == "block" else WARN if p.get(
                "verdict") == "prompt" else OK
            self._log(info, ts, topic, f"Keystroke cage: {n} key(s) at {p.get('wpm', 0)} wpm "
                                       f"→ {str(p.get('verdict', '')).upper()}", level)
        elif topic == "sandbox.storage":
            info.storage = {k: v for k, v in p.items() if k != "device"}
            self.inspected += 1
            if isinstance(p.get("score"), int):
                info.score = max(info.score or 0, p["score"])
            level = BAD if p.get("verdict") == "block" else WARN if p.get(
                "verdict") == "prompt" else OK
            extra = " — USB shortcut virus found" if p.get("cleanable") else ""
            self._log(info, ts, topic, f"Drive scan: {p.get('files_scanned', 0)} file(s) → "
                                       f"{str(p.get('verdict', '')).upper()}{extra}", level)
        elif topic == "sandbox.cleaned":
            info.cleaned = {k: v for k, v in p.items() if k != "device"}
            if p.get("ok"):
                self.cleaned += 1
                self._log(info, ts, topic, f"Virus removed: {p.get('moved', 0)} file(s) "
                                           f"quarantined", OK)
            else:
                self._log(info, ts, topic, f"Cleaning failed: {p.get('error') or 'see log'}",
                          BAD)
            if info.state == "cleaning":
                info.state = "blocked"
        elif topic == "device.removed":
            info.connected = False
            info.state = "removed"
            self._log(info, ts, topic, "Unplugged", INFO)
        else:
            return False
        if not info.device.get("label"):
            info.device["label"] = name
        return True

    def scanning(self, devpath: str) -> None:
        info = self.devices.get(devpath)
        if info is not None:
            info.state = "inspecting"

    def cleaning(self, devpath: str) -> None:
        info = self.devices.get(devpath)
        if info is not None:
            info.state = "cleaning"

    def forget_unplugged(self) -> int:
        gone = [k for k, d in self.devices.items() if not d.connected]
        for k in gone:
            del self.devices[k]
        return len(gone)
