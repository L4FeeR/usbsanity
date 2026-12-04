"""Read the audit trail back and rebuild what happened.

The daemon appends one JSON record per event to `events.jsonl` (see
`core.log.audit`). This module turns that flat stream into incidents: one per
time a device was plugged in, holding every record about it from detection to
removal. It is pure -- a list of dicts in, dataclasses out -- so all of it is
testable without a device, a daemon or root.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

# Worst first. A verdict lower in this list never overrides one higher up.
VERDICT_RANK = {"block": 4, "prompt": 3, "inspect": 2, "allow": 1, "pending": 0}

# Records with no device: the daemon's and the gate's own lifecycle.
SYSTEM_EVENTS = {"daemon.started", "daemon.stopped", "gate.engaged",
                 "gate.released", "gate.unlocked", "notify.digest"}


@dataclass(slots=True)
class LoadResult:
    records: list[dict[str, Any]]
    skipped: int = 0          # lines that were not valid JSON records
    path: Path | None = None


def load_events(path: Path) -> LoadResult:
    """Every record in the log, oldest first.

    A torn final line (the daemon killed mid-write) or a corrupted one is
    skipped and counted rather than aborting: a report from 999 good records
    is worth more than an exception about the 1000th.
    """
    result = LoadResult(records=[], path=path)
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                result.skipped += 1
                continue
            if not isinstance(rec, dict) or "event" not in rec \
                    or not isinstance(rec.get("ts"), (int, float)):
                result.skipped += 1
                continue
            result.records.append(rec)
    # Appends are ordered, but two writers (daemon + a CLI allow) can
    # interleave; a stable sort keeps same-timestamp records in file order.
    result.records.sort(key=lambda r: r["ts"])
    return result


_REL = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw])\s*$", re.I)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_when(text: str, now: float | None = None) -> float:
    """`30m`, `2h`, `7d` (that long ago) or an ISO date/time -> epoch seconds."""
    now = time.time() if now is None else now
    m = _REL.match(text)
    if m:
        return now - float(m.group(1)) * _UNITS[m.group(2).lower()]
    try:
        return datetime.fromisoformat(text.strip()).timestamp()
    except ValueError:
        raise ValueError(f"not a time: {text!r} (use e.g. 30m, 2h, 7d or "
                         f"2026-11-20T14:00)") from None


def filter_events(records: Iterable[dict[str, Any]], since: float | None = None,
                  until: float | None = None,
                  uid: str | None = None) -> list[dict[str, Any]]:
    out = []
    for r in records:
        if since is not None and r["ts"] < since:
            continue
        if until is not None and r["ts"] > until:
            continue
        if uid is not None and uid not in str(r.get("uid", "")):
            continue
        out.append(r)
    return out


@dataclass(slots=True)
class Incident:
    """Everything recorded about one device, from plug-in to unplug."""

    uid: str
    records: list[dict[str, Any]] = field(default_factory=list)
    number: int = 0                         # 1-based, chronological

    # -- basic facts ------------------------------------------------------
    @property
    def start(self) -> float:
        return self.records[0]["ts"]

    @property
    def end(self) -> float:
        return self.records[-1]["ts"]

    @property
    def duration(self) -> float:
        return self.end - self.start

    def _last(self, event: str) -> dict[str, Any] | None:
        for r in reversed(self.records):
            if r["event"] == event:
                return r
        return None

    def _all(self, *events: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r["event"] in events]

    def _field(self, name: str) -> Any:
        for r in self.records:
            if r.get(name):
                return r[name]
        return None

    @property
    def label(self) -> str:
        return self._field("label") or self.uid

    @property
    def vid_pid(self) -> str | None:
        return self._field("vid_pid")

    @property
    def devpath(self) -> str | None:
        return self._field("devpath")

    @property
    def removed(self) -> bool:
        return self._last("device.removed") is not None

    # -- what each module concluded ----------------------------------------
    @property
    def profile(self) -> dict[str, Any] | None:
        return self._last("device.profiled")

    @property
    def assessment(self) -> dict[str, Any] | None:
        return self._last("device.analyzed")

    @property
    def decision(self) -> dict[str, Any] | None:
        return self._last("policy.decision")

    @property
    def sandbox(self) -> dict[str, Any] | None:
        return self._last("sandbox.report")

    @property
    def storage(self) -> dict[str, Any] | None:
        return self._last("storage.report")

    @property
    def capture_path(self) -> str | None:
        rec = self._last("sandbox.capture")
        return rec.get("path") if rec else None

    @property
    def actions(self) -> list[dict[str, Any]]:
        """What was actually done to the device, by the daemon or a person."""
        return self._all("device.authorized", "device.blocked",
                         "operator.decision", "sandbox.live_detection")

    # -- the summary a person reads first ------------------------------------
    @property
    def score(self) -> int | None:
        scores = [r.get("score") for r in (self.assessment, self.sandbox, self.storage)
                  if r and isinstance(r.get("score"), int)]
        return max(scores) if scores else None

    @property
    def verdict(self) -> str | None:
        """The worst verdict any stage reached."""
        found = [r.get("verdict") for r in (self.assessment, self.decision,
                                             self.sandbox, self.storage) if r]
        found = [v for v in found if v in VERDICT_RANK]
        return max(found, key=VERDICT_RANK.__getitem__) if found else None

    @property
    def outcome(self) -> str:
        """Where the device ended up: the last authorize/block wins.

        "held" is a device that was never let through -- in enforce mode,
        the gate's default. "observed" is the observe-only daemon, which
        records but never acts.
        """
        for r in reversed(self.records):
            if r["event"] == "device.blocked":
                return "blocked"
            if r["event"] == "device.authorized":
                return "authorized"
        det = self._last("device.detected")
        if det is not None and det.get("authorized") is True:
            return "observed"
        return "held"

    @property
    def findings(self) -> list[dict[str, Any]]:
        """Every finding from every stage, with the stage that raised it.

        Reads `finding_detail` where present and falls back to bare ids for
        records written before the trail carried titles.
        """
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for stage, rec in (("analyzer", self.assessment), ("sandbox", self.sandbox),
                           ("storage", self.storage)):
            if not rec:
                continue
            detail = rec.get("finding_detail")
            items = detail if isinstance(detail, list) else [
                {"id": fid} for fid in rec.get("findings") or []]
            for item in items:
                if not isinstance(item, dict) or "id" not in item:
                    continue
                key = (stage, item["id"])
                if key in seen:
                    continue
                seen.add(key)
                out.append({"stage": stage, "title": item.get("title") or item["id"],
                            "severity": item.get("severity", ""),
                            "weight": item.get("weight"),
                            "attack": item.get("attack") or [], **item})
        return out

    @property
    def attack(self) -> list[str]:
        """MITRE ATT&CK technique ids across every finding, in first-seen order."""
        out: list[str] = []
        for f in self.findings:
            for t in f["attack"]:
                if t not in out:
                    out.append(t)
        return out

    @property
    def notable(self) -> bool:
        """Worth a person's attention: anything short of a plain allow."""
        return (self.verdict or "allow") != "allow" or self.outcome == "blocked"

    def summary(self) -> dict[str, Any]:
        return {
            "number": self.number, "uid": self.uid, "label": self.label,
            "vid_pid": self.vid_pid, "devpath": self.devpath,
            "start": self.start, "end": self.end, "removed": self.removed,
            "score": self.score, "verdict": self.verdict, "outcome": self.outcome,
            "attack": self.attack, "records": len(self.records),
        }


def build_incidents(records: Iterable[dict[str, Any]]) -> tuple[list[Incident],
                                                                list[dict[str, Any]]]:
    """Split the stream into per-device incidents plus the system records.

    A device's records belong to its open incident until it is unplugged; a
    fresh `device.detected` after that (or a second one without a removal in
    between -- a lost uevent) starts a new incident for the same uid, so a
    device plugged in three times yields three incidents.
    """
    incidents: list[Incident] = []
    system: list[dict[str, Any]] = []
    open_by_uid: dict[str, Incident] = {}

    for rec in records:
        uid = rec.get("uid")
        if not uid:
            system.append(rec)
            continue
        uid = str(uid)
        current = open_by_uid.get(uid)
        if current is not None and rec["event"] == "device.detected" and any(
                r["event"] == "device.detected" for r in current.records):
            current = None
        if current is None:
            current = Incident(uid=uid)
            incidents.append(current)
            open_by_uid[uid] = current
        current.records.append(rec)
        if rec["event"] == "device.removed":
            del open_by_uid[uid]

    incidents.sort(key=lambda i: i.start)
    for n, inc in enumerate(incidents, 1):
        inc.number = n
    return incidents, system


def select_incident(incidents: list[Incident], which: str | None) -> Incident | None:
    """`None`/"latest", a 1-based number, or (part of) a device uid/label.

    For a uid or label the most recent match wins: "the ducky" almost always
    means the last time the ducky was plugged in.
    """
    if not incidents:
        return None
    if which in (None, "", "latest", "last"):
        return incidents[-1]
    if which.isdigit():
        n = int(which)
        return incidents[n - 1] if 1 <= n <= len(incidents) else None
    needle = which.lower()
    for inc in reversed(incidents):
        if needle in inc.uid.lower() or needle in inc.label.lower():
            return inc
    return None


def describe(rec: dict[str, Any]) -> str:
    """One line of plain English for a timeline row."""
    e, g = rec["event"], rec.get
    if e == "device.detected":
        return (f"plugged in on port {g('devpath')} ({g('vid_pid')}), "
                f"{'already authorized' if g('authorized') else 'held at the gate'}")
    if e == "device.removed":
        return "unplugged"
    if e == "device.profiled":
        err = f" -- profile error: {g('error')}" if g("error") else ""
        return f"descriptors read: {g('classes') or 'nothing declared'}{err}"
    if e == "device.analyzed":
        n = len(g("findings") or [])
        return f"risk {g('score')}/100 -> {str(g('verdict')).upper()} ({n} finding(s))"
    if e == "policy.decision":
        src = f" [{g('source')}]" if g("source") else ""
        return f"decision {str(g('verdict')).upper()}{src}: {g('reason') or ''}".rstrip(": ")
    if e == "device.authorized":
        return "authorized -- driver allowed to bind"
    if e == "device.blocked":
        score = f" (score {g('score')})" if g("score") is not None else ""
        return f"BLOCKED{score}"
    if e == "operator.decision":
        who = f" by {g('user')}" if g("user") else ""
        keep = " and remembered" if g("remember") else ""
        return f"manual {g('action')}{who}{keep}"
    if e == "sandbox.started":
        return "caged: keystrokes grabbed, nothing reaches the desktop"
    if e == "sandbox.race_window_ms":
        return f"grab landed {g('ms')} ms after the device appeared"
    if e == "sandbox.live_detection":
        return f"injection detected mid-payload ({g('finding')}, {g('keystrokes')} keys)"
    if e == "sandbox.report":
        return (f"cage: {g('keystrokes')} keystroke(s), {g('wpm')} wpm -> "
                f"{str(g('verdict')).upper()} {g('score')}/100"
                f"{'' if g('contained', True) else ' -- NOT CONTAINED'}")
    if e == "sandbox.capture":
        return f"full capture saved: {g('path')}"
    if e == "storage.started":
        return "storage scan started (read-only, isolated mount)"
    if e == "storage.report":
        parts = g("partitions")
        where = ", ".join(map(str, parts)) if isinstance(parts, list) else parts
        return (f"storage: {g('files')} file(s) on {where or 'no partitions'} -> "
                f"{str(g('verdict')).upper()} {g('score')}/100"
                f"{' -- error: ' + str(g('error')) if g('error') else ''}")
    if e == "storage.clean_requested":
        who = f" (uid {g('requested_by')})" if g("requested_by") is not None else ""
        return f"clean requested from the UI{who}"
    if e == "storage.cleaned":
        err = f" -- {g('error')}" if g("error") else ""
        return (f"shortcut virus removed: {g('moved')} file(s) quarantined"
                f"{', ' + str(g('failed')) + ' failed' if g('failed') else ''}{err}")
    if e == "notify.sent":
        return f"desktop alert sent ({g('urgency')})"
    if e == "notify.digest":
        return f"{g('suppressed')} alert(s) folded into a digest"
    if e == "daemon.started":
        return f"daemon started ({g('mode')})"
    if e == "daemon.stopped":
        return "daemon stopped"
    if e == "gate.engaged":
        return f"gate engaged on {', '.join(g('hubs') or []) or 'no hubs'}" \
               f"{'' if g('enforce') else ' (observe only)'}"
    if e == "gate.released":
        return "gate released"
    if e == "gate.unlocked":
        return f"emergency unlock: {g('controllers')} controller(s) reopened"
    rest = {k: v for k, v in rec.items() if k not in ("ts", "event", "uid", "label")}
    return json.dumps(rest, default=str)[:160] if rest else ""
