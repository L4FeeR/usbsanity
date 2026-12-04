"""Messages for `usbsanity ui --demo`: the window with no daemon and no root.

A believable quarter of an hour on one machine. Every verdict, score, finding,
captured payload and drive scan is real -- the same analyzer, cage judgement
and storage scan run over the synthetic hardware that `simulate`, `replay`
and `scanfs --sample-worm` use -- serialized through the real protocol. Only
the timing and the gate's actions are staged.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from .. import __version__
from ..analyzer import analyze
from ..analyzer import samples as S
from ..core.config import SandboxConfig
from ..core.models import Decision, HidReport, StorageReport, Verdict
from ..ipc import protocol as P
from ..sandbox.filescan import scan_tree
from ..sandbox.hid import assess
from ..sandbox.payloads import PAYLOADS, make_shortcut_worm_drive
from ..sandbox.storage import assess_storage


def _at(dev, port: str, serial: str | None = "keep"):
    dev.devpath = port
    dev.syspath = f"/sys/devices/pci0000:00/usb{port.split('-')[0]}/{port}"
    if serial != "keep":
        dev.serial = serial
    return dev


def demo_messages(now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    t0 = now - 15 * 60
    out: list[dict] = [P.hello()]
    sandbox = SandboxConfig()

    # -- already on the bus when the daemon started ------------------------------
    present = []
    for dev, port in ((S.normal_keyboard(), "3-1"), (S.keyboard_mouse_combo(), "3-2"),
                      (S.normal_flash_drive(), "7-2")):
        _at(dev, port)
        dev.authorized = True
        dev.preexisting = True
        a = analyze(dev)
        present.append({"device": dev.to_dict(), "state": "authorized",
                        "verdict": a.verdict.value, "score": a.score,
                        "reason": "already connected when USBSanity started",
                        "findings": [f.to_dict() for f in a.findings],
                        "first_seen": t0 - 3600})
    out.append(P.snapshot([], [], devices=present, daemon={
        "version": __version__, "mode": "enforce", "started": t0 - 3600,
        "buses": ["usb7", "usb8", "usb9"], "pending": 1}))

    def arrive(dev, ts: float) -> None:
        dev.authorized = False
        out.append(P.event("device.detected", dev, ts=ts))
        out.append(P.event("device.profiled", dev, ts=ts + 0.01))

    def decide(dev, verdict, reason, ts, stage="arrival", source="analyzer", basis=None):
        out.append(P.event("policy.decision", Decision(
            device=dev, verdict=verdict, reason=reason, stage=stage, source=source,
            basis=basis), ts=ts))

    # -- 1. a Rubber Ducky: passes as a keyboard, caught by the cage -----------------
    ducky = _at(S.rubber_ducky(), "8-2")
    ts = t0 + 60
    arrive(ducky, ts)
    a = analyze(ducky)
    out.append(P.event("device.analyzed", a, ts=ts + 0.02))
    decide(ducky, Verdict.INSPECT, "it can type: watch what it types first", ts + 0.03,
           basis=a)
    builder, _, _ = PAYLOADS["windows-ducky"]
    report = HidReport(device=ducky, keystrokes=builder(), contained=True)
    assess(report, sandbox.injection_wpm_threshold)
    out.append(P.event("sandbox.report", report, ts=ts + 2.4))
    decide(ducky, report.verdict, report.reason, ts + 2.41, stage="cage", source="cage")

    # -- 2. a BadUSB flash drive that also declares a keyboard -------------------------
    bad = _at(S.badusb_flash_drive(), "7-1")
    ts = t0 + 4 * 60
    arrive(bad, ts)
    a = analyze(bad)
    out.append(P.event("device.analyzed", a, ts=ts + 0.02))
    decide(bad, a.verdict, a.reason, ts + 0.03, basis=a)

    # -- 3. a rogue network gadget, blocked and then unplugged ---------------------------
    rogue = _at(S.rogue_network_adapter(), "9-1")
    ts = t0 + 6 * 60
    arrive(rogue, ts)
    a = analyze(rogue)
    out.append(P.event("device.analyzed", a, ts=ts + 0.02))
    decide(rogue, a.verdict, a.reason, ts + 0.03, basis=a)
    out.append(P.event("device.removed", rogue, ts=ts + 48))

    # -- 4. a drive carrying a USB shortcut virus: blocked, cleanable ---------------------
    drive = _at(S.normal_flash_drive(), "7-3", serial="4C530001230915117465")
    ts = t0 + 9 * 60
    arrive(drive, ts)
    a = analyze(drive)
    out.append(P.event("device.analyzed", a, ts=ts + 0.02))
    decide(drive, Verdict.INSPECT, "storage device: scan before mounting", ts + 0.03,
           basis=a)
    root = make_shortcut_worm_drive(Path(tempfile.mkdtemp(prefix="usbsanity-demo-"))
                                    / "MYDRIVE")
    scan = scan_tree(root, label="MYDRIVE")
    storage = StorageReport(device=drive, partitions=["sdb1:exfat"],
                            files_scanned=scan.files_scanned, notable=scan.notable,
                            findings=scan.findings, iocs=scan.iocs, mounted=True,
                            infections={"sdb1": scan.infection}, duration=1.8)
    assess_storage(storage)
    out.append(P.event("sandbox.storage", storage, ts=ts + 2.9))
    decide(drive, storage.verdict, storage.reason, ts + 2.91, stage="storage",
           source="storage", basis=storage)

    # -- 5. a new keyboard typing like a person: held for you -----------------------------
    kbd = _at(S.normal_keyboard(), "8-4", serial="KB-77A1")
    ts = t0 + 13 * 60
    arrive(kbd, ts)
    a = analyze(kbd)
    out.append(P.event("device.analyzed", a, ts=ts + 0.02))
    decide(kbd, Verdict.INSPECT, "it can type: watch what it types first", ts + 0.03,
           basis=a)
    human, _, _ = PAYLOADS["human"]
    hreport = HidReport(device=kbd, keystrokes=human(), contained=True)
    assess(hreport, sandbox.injection_wpm_threshold)
    out.append(P.event("sandbox.report", hreport, ts=ts + 6.0))
    decide(kbd, Verdict.PROMPT, "typed at a human rhythm -- this may be you, so it is "
           "held for you to decide", ts + 6.01, stage="cage", source="cage")
    return out


def demo_clean_result(devpath: str, alert_label: str) -> list[dict]:
    """What the daemon streams after a successful clean: the result, then the
    rescan's clean report and the decision that lets the drive through."""
    device = {"devpath": devpath, "label": alert_label}
    now = time.time()
    return [
        {"type": "event", "topic": "sandbox.cleaned", "ts": now,
         "payload": {"device": device, "ok": True, "moved": 4, "failed": 0,
                     "quarantine": "/var/lib/usbsanity/quarantine/demo"}},
        {"type": "event", "topic": "sandbox.storage", "ts": now + 1.4,
         "payload": {"device": device, "verdict": "allow", "score": 0,
                     "reason": "scanned 3 file(s); nothing deceptive found",
                     "files_scanned": 3, "findings": [], "cleanable": False}},
        {"type": "event", "topic": "policy.decision", "ts": now + 1.41,
         "payload": {"device": device, "verdict": "allow", "stage": "storage",
                     "source": "storage", "reason": "nothing suspicious on the drive"}},
    ]
