"""A realistic audit log, for demonstrating M9 with no hardware and no root.

The verdicts, scores, findings and payload transcripts are the real ones: the
analyzer and the cage's judgement are run over the same synthetic devices and
keystroke streams that `simulate` and `replay` use. Only the timestamps and
the gate's actions are staged, because those need a USB port to happen.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..analyzer import analyze
from ..analyzer.samples import badusb_flash_drive, normal_flash_drive
from ..core.config import SandboxConfig
from ..core.log import finding_records
from ..core.models import HidReport, UsbDevice
from ..sandbox.hid import assess
from ..sandbox.payloads import PAYLOADS


class _Log:
    def __init__(self, start: float) -> None:
        self.t = start
        self.records: list[dict[str, Any]] = []

    def at(self, offset: float, event: str, **fields: Any) -> None:
        self.records.append({"ts": round(self.t + offset, 6), "event": event, **fields})

    def advance(self, seconds: float) -> None:
        self.t += seconds


def _arrival(log: _Log, dev: UsbDevice, port: str) -> Any:
    dev.devpath = port
    log.at(0.000, "device.detected", uid=dev.uid, label=dev.label,
           vid_pid=dev.vid_pid, devpath=port, authorized=False)
    log.at(0.012, "device.profiled", uid=dev.uid, label=dev.label,
           classes=dev.class_summary,
           interfaces=[i.describe() for i in dev.interfaces], error=None)
    a = analyze(dev)
    log.at(0.014, "device.analyzed", uid=dev.uid, label=dev.label, score=a.score,
           verdict=a.verdict.value, findings=[f.id for f in a.findings],
           finding_detail=finding_records(a.findings))
    return a


def _decision(log: _Log, offset: float, dev: UsbDevice, verdict: str, reason: str,
              stage: str = "arrival", source: str = "analyzer", sandbox: str = "",
              record_payload: bool = False) -> None:
    log.at(offset, "policy.decision", uid=dev.uid, fingerprint=dev.fingerprint,
           verdict=verdict, reason=reason, stage=stage, source=source,
           sandbox=sandbox, record_payload=record_payload, rule=None, enforced=True)


def write_sample_log(directory: Path, start: float | None = None) -> Path:
    """Write `events.jsonl` and `captures/` under `directory`. Returns the log."""
    directory.mkdir(parents=True, exist_ok=True)
    captures = directory / "captures"
    captures.mkdir(exist_ok=True)
    log = _Log(start if start is not None else time.time() - 3600)

    log.at(0, "daemon.started", mode="enforce")
    log.at(0.05, "gate.engaged", hubs=["usb7", "usb8"], enforce=True)

    # 1. A genuine flash drive: scanned, clean, let through.
    log.advance(312.4)
    drive = normal_flash_drive()
    _arrival(log, drive, "7-1")
    _decision(log, 0.015, drive, "inspect", "storage device: scan before mounting",
              sandbox="storage")
    log.at(0.020, "storage.started", uid=drive.uid, label=drive.label)
    log.at(2.810, "storage.report", uid=drive.uid, label=drive.label, verdict="allow",
           score=0, files=214, partitions=["sdb1"], mounted=True, error=None,
           iocs=[], findings=[], finding_detail=[])
    _decision(log, 2.811, drive, "allow", "nothing suspicious on the drive",
              stage="storage", source="storage")
    log.at(2.830, "device.authorized", uid=drive.uid, label=drive.label, devpath="7-1")
    log.at(611.0, "device.removed", uid=drive.uid, label=drive.label)

    # 2. A Rubber Ducky style injector: looks like a keyboard, caged, caught.
    log.advance(1104.7)
    builder, ducky, _desc = PAYLOADS["linux-ducky"]
    _arrival(log, ducky, "8-2")
    _decision(log, 0.015, ducky, "inspect", "it can type: watch what it types first",
              sandbox="hid")
    log.at(0.017, "device.authorized", uid=ducky.uid, label=ducky.label, devpath="8-2")
    log.at(0.018, "sandbox.started", uid=ducky.uid, label=ducky.label, devpath="8-2")
    log.at(0.031, "sandbox.race_window_ms", uid=ducky.uid, ms=4.12)
    report = HidReport(device=ducky, keystrokes=builder(), contained=True)
    assess(report, SandboxConfig().injection_wpm_threshold)
    typed = report.keystrokes[-1].offset if report.keystrokes else 0.0
    log.at(1.2 + min(typed, 0.4), "sandbox.live_detection", uid=ducky.uid,
           label=ducky.label, finding=report.findings[0].id if report.findings else "",
           keystrokes=min(len(report.keystrokes), 24))
    end = 1.2 + typed
    log.at(end + 0.5, "sandbox.report", uid=ducky.uid, label=ducky.label,
           verdict=report.verdict.value, score=report.score,
           keystrokes=len(report.keystrokes), wpm=round(report.wpm, 1),
           interval_cv=round(report.interval_cv, 4), contained=True,
           aborted_early=False, transcript=report.transcript[:2000],
           decoded=report.deobfuscated[:2000] or None,
           target=report.target.name if report.target else None,
           iocs=[i.value for i in report.iocs],
           findings=[f.id for f in report.findings],
           finding_detail=finding_records(report.findings))
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(log.t + end))
    cap = captures / f"{stamp}-{ducky.devpath}.json"
    cap.write_text(json.dumps(report.to_dict(), indent=1, default=str))
    log.at(end + 0.51, "sandbox.capture", uid=ducky.uid, label=ducky.label, path=str(cap))
    _decision(log, end + 0.52, ducky, report.verdict.value, report.reason,
              stage="cage", source="cage")
    log.at(end + 0.53, "device.blocked", uid=ducky.uid, label=ducky.label, devpath="8-2")
    log.at(end + 0.60, "notify.sent", uid=ducky.uid, label=ducky.label,
           urgency="critical")
    log.at(end + 41.0, "device.removed", uid=ducky.uid, label=ducky.label)

    # 3. A BadUSB flash drive that also declares a keyboard: blocked on sight.
    log.advance(860.2)
    bad = badusb_flash_drive()
    a = _arrival(log, bad, "7-1")
    _decision(log, 0.015, bad, "block", a.reason, record_payload=False)
    log.at(0.016, "device.blocked", uid=bad.uid, label=bad.label, devpath="7-1")
    log.at(0.017, "device.blocked", uid=bad.uid, label=bad.label, source="analyzer",
           score=a.score, findings=[f.id for f in a.findings])
    log.at(0.090, "notify.sent", uid=bad.uid, label=bad.label, urgency="critical")
    log.at(19.4, "device.removed", uid=bad.uid, label=bad.label)

    log.advance(300)
    log.at(0, "gate.released")
    log.at(0.01, "daemon.stopped")

    path = directory / "events.jsonl"
    with path.open("w") as fh:
        for rec in log.records:
            fh.write(json.dumps(rec, default=str) + "\n")
    return path
