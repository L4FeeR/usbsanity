"""M7 -- turns what the analyzer and the sandboxes *propose* into what is done.

Every other module hands in evidence: an Assessment on arrival, a cage report,
a storage report. This is the one place that weighs it against the user's
standing rules and the sandbox config, and publishes a single `Decision` per
step. The daemon carries decisions out and does no deciding of its own.

The order rules are applied in is the security argument, so it is spelled
out once here rather than scattered through branches:

  1. a BLOCK rule wins over everything -- the user said no;
  2. an analyzer BLOCK wins over a pin -- a pin is a serial number, and a
     serial is the easiest thing for an attacker to copy;
  3. a pin (device ALLOW rule) resolves what is left: PROMPT, and INSPECT on
     anything that cannot type. A pinned device that *can* type still goes
     through the cage unless `pin_skips_cage` says otherwise, because a
     Rubber Ducky imitating your keyboard is exactly the attack;
  4. otherwise the analyzer's proposal, routed to a sandbox where one exists
     and held for a person where none does.

A device held for a person is "pending": it is listed in `pending.json` so
the CLI can show it, and re-decided whenever the rules file changes, so
`usbsanity allow --remember` on a held device takes effect without a restart.
"""

import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..core.config import Config
from ..core.events import Event, EventBus, Topic
from ..core.log import audit, get_logger
from ..core.models import (
    Assessment, Decision, HidReport, StorageReport, UsbDevice, Verdict,
)
from .store import ALLOW, BLOCK, PolicyStore, Rule

log = get_logger("policy")


class PolicyEngine:
    def __init__(self, bus: EventBus, config: Config,
                 store: PolicyStore | None = None, *,
                 enforcing: bool | None = None,
                 is_authorized: Callable[[str], bool] | None = None,
                 guards: Callable[[UsbDevice], bool] | None = None) -> None:
        self.bus = bus
        self.config = config
        self.store = store or PolicyStore(config.policy.rules_path)
        self.enforcing = (config.interceptor.enforce if enforcing is None
                          else enforcing)
        # Injected rather than imported: modules do not import each other, and
        # tests have no sysfs. Used to notice a held device someone released
        # by hand with `usbsanity allow`.
        self._is_authorized = is_authorized
        # Whether the gate controls a device's bus. One it does not arrived
        # authorized, so "holding" it would be a claim, not a fact.
        self._guards = guards or (lambda dev: True)
        self.pending_path = Path(config.policy.pending_path)
        self.held: dict[str, tuple[Decision, float]] = {}   # syspath -> (decision, since)
        self._lock = threading.RLock()

    # -- wiring ------------------------------------------------------------
    def register(self) -> None:
        self.bus.subscribe(Topic.DEVICE_ANALYZED, self._on_analyzed)
        self.bus.subscribe(Topic.SANDBOX_REPORT, self._on_cage_report)
        self.bus.subscribe(Topic.SANDBOX_STORAGE, self._on_storage_report)
        self.bus.subscribe(Topic.DEVICE_REMOVED, self._on_removed)
        self.bus.subscribe(Topic.USER_COMMAND, self._on_user_command)
        self._write_pending()

    # -- the rulings, pure enough to test without a bus ----------------------
    def decide_arrival(self, assessment: Assessment) -> Decision:
        dev = assessment.device
        sandbox = self.config.sandbox
        rule = self.store.match(dev)

        def decision(verdict: Verdict, reason: str, source: str = "analyzer",
                     **kw: Any) -> Decision:
            return Decision(device=dev, verdict=verdict, reason=reason,
                            stage="arrival", source=source, rule=rule,
                            basis=assessment, **kw)

        if rule is not None and rule.action == BLOCK:
            return decision(Verdict.BLOCK, f"blocked by rule {rule.id}: "
                            f"{rule.describe()}", source="rule")

        if dev.internal and self.config.interceptor.trust_internal:
            # Before the analyzer's verdict on purpose: blocking or caging the
            # machine's own keyboard is the lockout this tool must never cause.
            return decision(Verdict.ALLOW, "built into this machine (internal port)",
                            source="internal")

        if assessment.verdict is Verdict.BLOCK:
            reason = assessment.reason
            if rule is not None:
                reason = (f"pinned by rule {rule.id}, but a pin never overrides "
                          f"the analyzer's block: {assessment.reason}")
            return decision(Verdict.BLOCK, reason,
                            record_payload=(sandbox.enabled
                                            and sandbox.cage_blocked_hid
                                            and dev.has_keyboard))

        if rule is not None:   # an ALLOW pin
            return self._pinned(dev, rule, decision)

        if self._storage_scan_applies(dev, assessment.verdict):
            return decision(Verdict.INSPECT, "reading the drive before trusting it",
                            sandbox="storage")
        if assessment.verdict is Verdict.ALLOW:
            return decision(Verdict.ALLOW, assessment.reason)
        if assessment.verdict is Verdict.INSPECT and dev.has_keyboard:
            if sandbox.enabled:
                return decision(Verdict.INSPECT, assessment.reason, sandbox="hid")
            return decision(Verdict.PROMPT, "can type, and the keystroke cage is "
                            "disabled in config")
        if assessment.verdict is Verdict.INSPECT:
            return decision(Verdict.PROMPT, "needs behavioural analysis of a "
                            f"non-HID device, which does not exist: {assessment.reason}")
        return decision(Verdict.PROMPT, assessment.reason)

    def _pinned(self, dev: UsbDevice, rule: Rule, decision) -> Decision:
        sandbox = self.config.sandbox
        if (dev.has_keyboard and sandbox.enabled
                and not self.config.policy.pin_skips_cage):
            return decision(Verdict.INSPECT, f"pinned by rule {rule.id}, but it "
                            "can type, so it is caged anyway", source="rule",
                            sandbox="hid")
        if self._storage_scan_applies(dev, Verdict.ALLOW):
            # A pin says the drive is yours, not that what is on it is clean.
            return decision(Verdict.INSPECT, f"pinned by rule {rule.id}; reading "
                            "the drive before trusting it", source="rule",
                            sandbox="storage")
        return decision(Verdict.ALLOW, f"pinned by rule {rule.id}", source="rule")

    def _storage_scan_applies(self, dev: UsbDevice, verdict: Verdict) -> bool:
        sandbox = self.config.sandbox
        return (dev.has_storage and not dev.has_keyboard
                and sandbox.enabled and sandbox.inspect_storage
                and verdict in (Verdict.ALLOW, Verdict.INSPECT))

    @staticmethod
    def decide_report(report: HidReport | StorageReport) -> Decision:
        """A sandbox report is evidence of what the device did, and a pin is
        not evidence of anything -- so it is taken as it stands."""
        stage = "cage" if isinstance(report, HidReport) else "storage"
        verdict = report.verdict
        if verdict is Verdict.PENDING:
            verdict = Verdict.PROMPT
        if getattr(report, "blocked_on_arrival", False):
            verdict = Verdict.BLOCK
        return Decision(device=report.device, verdict=verdict,
                        reason=report.reason or f"{stage} verdict",
                        stage=stage, source=stage, basis=report)

    # -- bus handlers ------------------------------------------------------
    def _on_analyzed(self, event: Event) -> None:
        assessment: Assessment = event.payload
        dev = assessment.device
        headline = log.warning if assessment.score >= 35 else log.info
        headline("VERDICT %s  %s [%s] on %s  score %d/100",
                 assessment.verdict.value.upper(), dev.label, dev.vid_pid,
                 dev.devpath, assessment.score)
        log.info("  %s", assessment.reason)
        log.info("  interfaces: %s", dev.class_summary or "unknown")
        for f in assessment.findings:
            log.info("    [%-8s] +%-3d %s", str(f.severity).upper(), f.weight, f.title)
        self._apply(self.decide_arrival(assessment))

    def _on_cage_report(self, event: Event) -> None:
        self._apply(self.decide_report(event.payload))

    def _on_storage_report(self, event: Event) -> None:
        self._apply(self.decide_report(event.payload))

    def _on_removed(self, event: Event) -> None:
        dev: UsbDevice = event.payload
        with self._lock:
            gone = self.held.pop(dev.syspath, None)
        if gone is not None:
            log.info("held device %s was unplugged; no longer pending", dev.label)
            self._write_pending()

    def _on_user_command(self, event: Event) -> None:
        """An in-process decision on a held device, e.g. from the UI (M8).

        Payload: {"action": "allow" | "block", "devpath": "4-2"}. Only a held
        device can be decided this way; anything else is the CLI's job.
        """
        cmd = event.payload or {}
        action, target = cmd.get("action"), cmd.get("devpath", "")
        if action not in (ALLOW, BLOCK):
            log.error("ignoring user command with action %r", action)
            return
        with self._lock:
            hit = next((d for d, _ in self.held.values()
                        if target in (d.device.devpath, d.device.syspath)), None)
        if hit is None:
            log.warning("user command for %s, which is not held", target)
            return
        verdict = Verdict.ALLOW if action == ALLOW else Verdict.BLOCK
        self._apply(Decision(device=hit.device, verdict=verdict,
                             reason="decided by the user", stage="user",
                             source="user", basis=hit.basis))

    # -- periodic ----------------------------------------------------------
    def tick(self) -> None:
        """Pick up rule changes and hands-on releases for held devices.

        Called from the daemon's main loop about once a second. Cheap when
        nothing changed: one stat() of the rules file.
        """
        changed = self.store.reload()
        with self._lock:
            held = [d for d, _ in self.held.values()]
        for d in held:
            dev = d.device
            if self._is_authorized is not None and self._is_authorized(dev.syspath):
                # Someone ran `usbsanity allow` on it. Their decision, already
                # carried out; it only needs to stop being listed as pending.
                self._apply(Decision(device=dev, verdict=Verdict.ALLOW,
                                     reason="released by hand", stage="user",
                                     source="user", basis=d.basis),
                            execute=False)
                continue
            if not changed:
                continue
            rule = self.store.match(dev)
            if rule is None:
                continue
            if rule.action == BLOCK:
                self._apply(Decision(device=dev, verdict=Verdict.BLOCK,
                                     reason=f"blocked by rule {rule.id}",
                                     stage="rule", source="rule", rule=rule,
                                     basis=d.basis))
            elif d.stage == "arrival":
                new = self._pinned(dev, rule, lambda v, r, source, **kw: Decision(
                    device=dev, verdict=v, reason=r, stage="rule", source=source,
                    rule=rule, basis=d.basis, **kw))
                self._apply(new)
            else:
                # Held after a sandbox already ran: the user has seen that
                # report and pinned it anyway. Running it again would only
                # produce the same report.
                self._apply(Decision(device=dev, verdict=Verdict.ALLOW,
                                     reason=f"pinned by rule {rule.id} after "
                                     f"the {d.stage} report", stage="rule",
                                     source="rule", rule=rule, basis=d.basis))

    # -- bookkeeping -------------------------------------------------------
    def enforced(self, dev: UsbDevice) -> bool:
        return self.enforcing and self._guards(dev)

    def _apply(self, decision: Decision, execute: bool = True) -> None:
        dev = decision.device
        decision.enforced = self.enforced(dev)
        if decision.enforced:
            with self._lock:
                if decision.held:
                    self.held[dev.syspath] = (decision, time.time())
                else:
                    self.held.pop(dev.syspath, None)
            self._write_pending()
        audit("policy.decision", uid=dev.uid, fingerprint=dev.fingerprint,
              **{k: v for k, v in decision.to_dict().items() if k != "device"})
        if execute:
            self.bus.publish(Topic.POLICY_DECISION, decision)

    def pending(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.held.values())
        return [{
            "devpath": d.device.devpath, "syspath": d.device.syspath,
            "vid_pid": d.device.vid_pid, "label": d.device.label,
            "serial": d.device.serial or "", "fingerprint": d.device.fingerprint,
            "interfaces": d.device.class_summary, "reason": d.reason,
            "stage": d.stage, "since": since,
        } for d, since in items]

    def _write_pending(self) -> None:
        if not self.enforcing:
            return
        body = json.dumps({"version": 1, "pending": self.pending()}, indent=2) + "\n"
        tmp = self.pending_path.with_suffix(".tmp")
        try:
            self.pending_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "w") as fh:
                fh.write(body)
            os.replace(tmp, self.pending_path)
        except OSError as exc:
            # Only the CLI listing suffers; the devices stay held regardless.
            log.debug("could not write %s: %s", self.pending_path, exc)


def read_pending(path: Path | str) -> list[dict[str, Any]]:
    """What a running daemon is holding, for `usbsanity pending`."""
    try:
        return json.loads(Path(path).read_text()).get("pending", [])
    except FileNotFoundError:
        return []
