"""What is on the bus right now, for the UI's dashboard and device tab.

The pipeline is event-driven and forgets a device once it has been decided;
the dashboard needs the opposite -- every device currently connected, with
what it is, what the analyzer thought of it and where it ended up, including
the ones that were already plugged in when the daemon started and so never
went through the pipeline at all. This keeps that picture, from the bus,
and hands a JSON-ready copy to every UI that connects.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from .core.events import Event, EventBus, Topic
from .core.models import UsbDevice

# Decision verdict -> where the device sits, as the UI words it.
STATE_FOR_VERDICT = {"allow": "authorized", "block": "blocked",
                     "prompt": "held", "inspect": "inspecting"}


def _findings(obj: Any) -> list[dict[str, Any]]:
    return [f.to_dict() for f in getattr(obj, "findings", []) or []]


class Inventory:
    def __init__(self, bus: EventBus,
                 is_authorized: Callable[[str], bool] | None = None) -> None:
        self.bus = bus
        self.is_authorized = is_authorized
        self._lock = threading.Lock()
        self._devices: dict[str, dict[str, Any]] = {}     # by devpath

    def register(self) -> None:
        for topic, handler in ((Topic.DEVICE_DETECTED, self._on_device),
                               (Topic.DEVICE_PROFILED, self._on_device),
                               (Topic.DEVICE_ANALYZED, self._on_analyzed),
                               (Topic.POLICY_DECISION, self._on_decision),
                               (Topic.SANDBOX_REPORT, self._on_report),
                               (Topic.SANDBOX_STORAGE, self._on_report),
                               (Topic.DEVICE_REMOVED, self._on_removed)):
            self.bus.subscribe(topic, handler)

    def seed(self, devices: list[UsbDevice]) -> None:
        """Devices already connected at startup: they never pass through the
        pipeline, so the dashboard would not know about them otherwise."""
        for dev in devices:
            try:
                from .profiler import profile_device
                if not dev.profiled:
                    profile_device(dev)
            except Exception:
                pass
            entry = self._entry(dev)
            entry["state"] = "authorized" if dev.authorized else "held"
            entry["reason"] = "already connected when USBSanity started"

    # -- bus handlers ------------------------------------------------------------
    def _entry(self, dev: UsbDevice) -> dict[str, Any]:
        with self._lock:
            entry = self._devices.get(dev.devpath)
            if entry is None or entry.get("syspath") != dev.syspath:
                entry = self._devices[dev.devpath] = {
                    "syspath": dev.syspath, "first_seen": time.time(),
                    "state": "detected", "verdict": "", "score": None,
                    "reason": "", "findings": [], "sandbox": None, "storage": None}
            entry["device"] = dev
            entry["updated"] = time.time()
            return entry

    def _on_device(self, event: Event) -> None:
        dev: UsbDevice = event.payload
        entry = self._entry(dev)
        if event.topic == Topic.DEVICE_DETECTED:
            entry["state"] = "authorized" if dev.authorized else "detected"

    def _on_analyzed(self, event: Event) -> None:
        a = event.payload
        entry = self._entry(a.device)
        entry.update(verdict=a.verdict.value, score=a.score, reason=a.reason,
                     findings=_findings(a))
        if entry["state"] in ("detected", "authorized"):
            entry["state"] = "analyzed" if entry["state"] == "detected" else "authorized"

    def _on_decision(self, event: Event) -> None:
        d = event.payload
        entry = self._entry(d.device)
        entry["state"] = STATE_FOR_VERDICT.get(d.verdict.value, entry["state"])
        if not getattr(d, "enforced", True):
            entry["state"] = "observed"
        entry["decision"] = {"verdict": d.verdict.value, "reason": d.reason,
                             "stage": d.stage, "source": d.source}

    def _on_report(self, event: Event) -> None:
        r = event.payload
        entry = self._entry(r.device)
        key = "storage" if event.topic == Topic.SANDBOX_STORAGE else "sandbox"
        entry[key] = r.to_dict()
        entry[key].pop("device", None)
        if isinstance(r.score, int) and (entry["score"] is None or r.score > entry["score"]):
            entry["score"] = r.score

    def _on_removed(self, event: Event) -> None:
        with self._lock:
            self._devices.pop(event.payload.devpath, None)

    def device(self, devpath: str) -> UsbDevice | None:
        with self._lock:
            entry = self._devices.get(devpath)
        return entry["device"] if entry else None

    # -- for the UI -----------------------------------------------------------------
    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            entries = list(self._devices.values())
        out = []
        for e in entries:
            dev: UsbDevice = e["device"]
            if self.is_authorized is not None:
                try:
                    dev.authorized = bool(self.is_authorized(dev.syspath))
                except Exception:
                    pass
            row = {k: v for k, v in e.items() if k not in ("device", "syspath")}
            row["device"] = dev.to_dict()
            out.append(row)
        return out
