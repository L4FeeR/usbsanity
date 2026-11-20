"""Desktop alerts for finished assessments.

Subscribes to `device.analyzed` and puts what matters in front of the user,
because a security daemon that only writes to a log file nobody reads has
not actually told anyone anything.

The whole design problem here is restraint. A USB port that is flapping, a hub
being plugged in, or a re-enumerating device can each produce assessments
several times a second, and a popup for every one of them trains the user to
dismiss popups. Three separate brakes are applied:

  * relevance -- a clean, allowed device is not news and is never announced;
  * repetition -- the same device saying the same thing is announced once per
    cooldown window, and re-announcements *replace* the old bubble rather
    than stacking under it;
  * volume    -- a hard ceiling per minute, with anything over it collapsed
    into a single "N more" digest.
"""

import dataclasses
import html
import math
import queue
import threading
import time
from collections import OrderedDict

from ..core.config import NotifyConfig
from ..core.events import Event, EventBus, Topic
from ..core.log import audit, get_logger
from ..core.models import (
    Assessment, Decision, HidReport, Severity, StorageReport, Verdict,
)
from .desktop import Session, find_sessions, send

log = get_logger("notify")

# How a verdict is dressed up on screen. Order matters only in that BLOCK is
# the one allowed to be sticky -- everything else expires on its own.
STYLE: dict[Verdict, tuple[str, str, str]] = {
    # verdict:        (urgency,   icon,                          headline verb)
    Verdict.BLOCK:   ("critical", "security-low",                "blocked"),
    Verdict.INSPECT: ("normal",   "dialog-warning",              "held for inspection"),
    Verdict.PROMPT:  ("normal",   "dialog-question",             "needs a decision"),
    Verdict.ALLOW:   ("low",      "drive-removable-media-usb",   "allowed"),
    Verdict.PENDING: ("low",      "drive-removable-media-usb",   "pending"),
}
MAX_FINDINGS_SHOWN = 3
# How much of a captured payload to put in the bubble. Enough to recognise
# the attack at a glance; the whole thing is in the audit log.
MAX_TRANSCRIPT_CHARS = 180
# How long a discovered session list is trusted before being looked up again.
# It has to expire: under systemd the daemon starts before anyone has logged
# in, so the list found at startup is empty and would stay empty forever.
SESSION_TTL = 30.0
# Enough history to keep replacing the bubble for devices in active use,
# without growing without bound on a machine that has been up for months.
REPLACE_CACHE = 128


def _esc(text: str) -> str:
    """mako renders Pango markup, so raw device strings must be escaped.

    Device names come off the device itself, i.e. from an attacker on a
    hostile device. `<b>` in a product name should never reach the renderer.
    """
    return html.escape(text, quote=False)


def render(assessment: Assessment, enforcing: bool) -> tuple[str, str, str, str]:
    """Turn an assessment into (summary, body, urgency, icon).

    The wording follows what actually happened, which depends on whether the
    gate is armed: in observe-only mode nothing was blocked, and saying
    otherwise would be a lie told in a security alert.
    """
    dev = assessment.device
    urgency, icon, verb = STYLE.get(assessment.verdict, STYLE[Verdict.PENDING])
    # A critical finding outranks a mild verdict -- that combination means the
    # thresholds disagreed with the rule, and the user should see the rule.
    if assessment.max_severity >= Severity.CRITICAL:
        urgency = "critical"

    if not enforcing:
        verb = "flagged" if assessment.verdict is not Verdict.ALLOW else "seen"

    summary = f"USB {verb}: {_esc(dev.label)}"

    lines = [
        f"<b>risk {assessment.score}/100</b>  ·  {_esc(dev.vid_pid)} on {_esc(dev.devpath)}",
        _esc(dev.class_summary or "unknown interfaces"),
    ]
    for finding in assessment.findings[:MAX_FINDINGS_SHOWN]:
        lines.append(f"• {_esc(finding.title)}")
    extra = len(assessment.findings) - MAX_FINDINGS_SHOWN
    if extra > 0:
        lines.append(f"  …and {extra} more finding{'s' if extra > 1 else ''}")

    if not enforcing:
        lines.append("<i>observe-only: the device was not touched</i>")
    elif assessment.verdict is Verdict.BLOCK:
        lines.append(f"<i>left unauthorized · sudo usbsanity allow {_esc(dev.devpath)}</i>")
    elif assessment.verdict in (Verdict.INSPECT, Verdict.PROMPT):
        lines.append(f"<i>held · sudo usbsanity allow {_esc(dev.devpath)} "
                     f"--remember</i>")

    return summary, "\n".join(lines), urgency, icon


def render_hid_report(report: HidReport) -> tuple[str, str, str, str]:
    """Turn a cage report into (summary, body, urgency, icon).

    Different enough from an assessment to deserve its own renderer: the
    headline here is not a risk score, it is the payload. Someone reading
    this bubble wants to see what the thing typed.
    """
    dev = report.device

    if report.verdict is Verdict.ALLOW:
        verb = "keyboard cleared" if report.typed else "keyboard quiet"
        urgency, icon = "low", "input-keyboard"
    elif report.verdict is Verdict.PROMPT:
        # Hostile-looking content at a human rhythm. Saying "injection" here
        # would be an accusation the evidence does not support.
        verb = "keyboard held"
        urgency, icon = "normal", "dialog-question"
    else:
        verb = "INJECTION BLOCKED" if report.contained else "INJECTION DETECTED"
        urgency, icon = "critical", "security-low"

    summary = f"USB {verb}: {_esc(dev.label)}"

    rate = "—" if math.isinf(report.wpm) else f"{report.wpm:.0f} wpm"
    lines = [
        f"<b>{len(report.keystrokes)} keystrokes</b> · {rate} · "
        f"{_esc(dev.vid_pid)} on {_esc(dev.devpath)}",
    ]

    if report.transcript:
        # `[ENTER]` is already in the transcript, so the newline it carries
        # would render as "[ENTER] ⏎" -- the same fact twice. Collapse it.
        payload = " ".join(report.transcript.split("\n")).strip()
        if len(payload) > MAX_TRANSCRIPT_CHARS:
            payload = payload[:MAX_TRANSCRIPT_CHARS] + "…"
        lines.append(f"<tt>{_esc(payload)}</tt>")

    # The decoded form is the useful one. A bubble showing only
    # `-enc aQBlAHgA...` tells the reader nothing they can act on.
    if report.deobfuscated:
        decoded = report.deobfuscated
        if len(decoded) > MAX_TRANSCRIPT_CHARS:
            decoded = decoded[:MAX_TRANSCRIPT_CHARS] + "…"
        lines.append(f"<b>decoded:</b> <tt>{_esc(decoded)}</tt>")

    for finding in report.findings[:MAX_FINDINGS_SHOWN]:
        lines.append(f"• {_esc(finding.title)}")
    extra = len(report.findings) - MAX_FINDINGS_SHOWN
    if extra > 0:
        lines.append(f"  …and {extra} more indicator{'s' if extra > 1 else ''}")

    # Where it calls home and who it was written for -- the two things an
    # operator acts on first.
    context = []
    if report.target is not None and report.target.known:
        context.append(f"aimed at {report.target.name}")
    network = [i for i in report.iocs if i.kind in ("url", "host:port")]
    if network:
        context.append(f"calls {_esc(network[0].value)}")
    if context:
        lines.append(" · ".join(context))

    if report.verdict is not Verdict.ALLOW:
        # The single most important line: did the keystrokes land or not?
        lines.append("<i>keystrokes were contained — nothing reached the "
                     "system</i>" if report.contained else
                     "<i>NOT contained — these keystrokes reached the "
                     "session</i>")
    if report.verdict is Verdict.PROMPT:
        lines.append(f"<i>human rhythm, so held rather than blocked · "
                     f"sudo usbsanity allow {_esc(dev.devpath)}</i>")
    if report.aborted_early:
        lines.append("<i>cut off mid-payload on a live detection</i>")
    if report.blocked_on_arrival:
        lines.append("<i>already blocked on its descriptors; caged only to "
                     "record what it would have done</i>")

    return summary, "\n".join(lines), urgency, icon


def render_storage_report(report: StorageReport) -> tuple[str, str, str, str]:
    """Turn a drive scan into (summary, body, urgency, icon).

    Leads with the files that are lying about themselves, because that is
    what the reader needs to recognise: not "threats found", but "the thing
    you were about to double-click is an executable".
    """
    dev = report.device

    if report.verdict is Verdict.ALLOW:
        verb, urgency, icon = "drive clean", "low", "drive-removable-media-usb"
    elif report.verdict is Verdict.PROMPT:
        verb, urgency, icon = "drive held", "normal", "dialog-question"
    else:
        verb, urgency, icon = "MALICIOUS DRIVE", "critical", "security-low"

    summary = f"USB {verb}: {_esc(dev.label)}"

    where = ", ".join(report.partitions) or "no partition"
    lines = [f"<b>{report.files_scanned} files</b> · {_esc(where)} · "
             f"{_esc(dev.vid_pid)} on {_esc(dev.devpath)}"]

    for finding in report.findings[:MAX_FINDINGS_SHOWN]:
        lines.append(f"• {_esc(finding.title)}")
    extra = len(report.findings) - MAX_FINDINGS_SHOWN
    if extra > 0:
        lines.append(f"  …and {extra} more")

    network = [i for i in report.iocs if i.kind in ("url", "host:port")]
    if network:
        lines.append(f"calls {_esc(network[0].value)}")

    if report.error:
        lines.append(f"<i>{_esc(report.error)}</i>")
    elif report.verdict is Verdict.BLOCK:
        lines.append("<i>mounted read-only in isolation; nothing was executed</i>")
    if report.truncated:
        lines.append("<i>scan hit its limit — the drive may hold more</i>")

    return summary, "\n".join(lines), urgency, icon


class Throttle:
    """Repeat suppression plus a token bucket, in one place so the policy is
    readable rather than scattered through the send path."""

    def __init__(self, cooldown: float, max_per_minute: int) -> None:
        self.cooldown = cooldown
        self.capacity = max(1, max_per_minute)
        self._tokens = float(self.capacity)
        # Left unset until the first check, so that an injected clock (tests,
        # or any future replay of a recorded session) is not measured against
        # a monotonic reading taken at construction time.
        self._last_refill: float | None = None
        self._recent: OrderedDict[str, tuple[float, str]] = OrderedDict()

    def _refill(self, now: float) -> None:
        if self._last_refill is None:
            self._last_refill = now
            return
        elapsed = max(0.0, now - self._last_refill)
        self._last_refill = now
        self._tokens = min(self.capacity, self._tokens + elapsed * self.capacity / 60.0)

    def check(self, key: str, signature: str, now: float | None = None,
              allow_flood: bool = False) -> str:
        """Return "send", "repeat" or "flood".

        `allow_flood` exempts one alert from the rate ceiling -- a caught
        injection, which must never be dropped for being the sixth popup this
        minute. It is exempt from the ceiling only: the repeat cooldown still
        applies above, and the alert is still recorded below, so an exempt
        alert cannot itself become the flood.
        """
        now = time.monotonic() if now is None else now
        previous = self._recent.get(key)
        if previous is not None:
            seen_at, seen_sig = previous
            # A *changed* verdict for the same device is real news and skips
            # the cooldown; an identical one inside the window is not.
            if seen_sig == signature and now - seen_at < self.cooldown:
                return "repeat"

        self._refill(now)
        if self._tokens < 1.0 and not allow_flood:
            return "flood"
        self._tokens = max(0.0, self._tokens - 1.0)

        self._recent[key] = (now, signature)
        self._recent.move_to_end(key)
        while len(self._recent) > REPLACE_CACHE:
            self._recent.popitem(last=False)
        return "send"

    def has_token(self, now: float | None = None) -> bool:
        self._refill(time.monotonic() if now is None else now)
        return self._tokens >= 1.0

    def take_token(self) -> None:
        self._tokens = max(0.0, self._tokens - 1.0)


class Notifier:
    """Bus subscriber that pushes assessments to the desktop.

    Sending runs on its own thread. The bus dispatches synchronously on the
    publisher's thread, and that thread is the one deciding whether to
    authorize a device -- it must not wait on a notification daemon.
    """

    def __init__(self, bus: EventBus, config: NotifyConfig,
                 enforcing: bool = False) -> None:
        self.bus = bus
        self.config = config
        self.enforcing = enforcing
        self.throttle = Throttle(config.cooldown_seconds, config.max_per_minute)
        self.sessions: list[Session] = []
        self._queue: queue.Queue[Assessment | None] = queue.Queue(maxsize=64)
        self._worker: threading.Thread | None = None
        self._ids: OrderedDict[tuple[int, str], int] = OrderedDict()
        self._sessions_at = 0.0
        self._suppressed = 0
        self._warned_no_session = False
        # Fingerprints of pinned devices sent to a sandbox. Their clean
        # report is a rule doing its job, not news.
        self._pinned_in_sandbox: set[str] = set()

    # -- wiring ------------------------------------------------------------
    def register(self) -> None:
        if not self.config.enabled:
            log.debug("desktop notifications disabled by config")
            return
        self._refresh_sessions(force=True)
        if not self.sessions:
            log.info("no desktop session yet; will look again when there is "
                     "something to report")
        self._worker = threading.Thread(target=self._run, name="usbsanity-notify",
                                        daemon=True)
        self._worker.start()
        # Arrival alerts follow the policy decision, not the raw assessment:
        # what the user needs to hear is what was done, and nothing at all
        # when it was done by a rule they wrote themselves.
        self.bus.subscribe(Topic.POLICY_DECISION, self._on_decision)
        self.bus.subscribe(Topic.SANDBOX_REPORT, self._on_sandbox_report)
        self.bus.subscribe(Topic.SANDBOX_STORAGE, self._on_sandbox_report)

    def stop(self) -> None:
        self.bus.unsubscribe(self._on_decision)
        self.bus.unsubscribe(self._on_analyzed)
        self.bus.unsubscribe(self._on_sandbox_report)
        if self._worker is not None and self._worker.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=3.0)
        self._worker = None

    def _refresh_sessions(self, force: bool = False) -> None:
        """Re-discover who is logged in, at most every SESSION_TTL seconds."""
        now = time.monotonic()
        if not force and now - self._sessions_at < SESSION_TTL:
            return
        self._sessions_at = now
        found = find_sessions(self.config.user)
        if {s.uid for s in found} != {s.uid for s in self.sessions}:
            # A different set of people are at the machine, so the ids we were
            # replacing bubbles with no longer mean anything.
            self._ids.clear()
            if found:
                log.info("desktop notifications -> %s",
                         ", ".join(s.username for s in found))
                self._warned_no_session = False
        self.sessions = found

    # -- intake ------------------------------------------------------------
    def _on_analyzed(self, event: Event) -> None:
        assessment: Assessment = event.payload
        if not self._is_newsworthy(assessment):
            return
        try:
            self._queue.put_nowait(assessment)
        except queue.Full:
            # The queue only fills if the notification daemon has wedged.
            # Dropping is correct: stale USB alerts help nobody.
            log.debug("notification queue full; dropping alert for %s",
                      assessment.device.label)

    def _on_decision(self, event: Event) -> None:
        decision: Decision = event.payload
        if decision.stage != "arrival" or not isinstance(decision.basis, Assessment):
            # Sandbox outcomes arrive as their own reports, with the payload
            # in them; rule and user decisions are ones the user just made.
            return
        if decision.source == "rule":
            if decision.verdict is Verdict.INSPECT:
                self._pinned_in_sandbox.add(decision.device.fingerprint)
            return
        assessment = decision.basis
        if decision.sandbox != "storage":
            # Show what is being done. A drive routed to the scanner keeps the
            # analyzer's verdict: a clean drive is not news until its contents
            # say otherwise, and the scan reports for itself.
            assessment = dataclasses.replace(
                assessment, verdict=decision.verdict, reason=decision.reason)
        if not self._is_newsworthy(assessment):
            return
        try:
            self._queue.put_nowait((assessment, decision.enforced))
        except queue.Full:
            log.debug("notification queue full; dropping alert for %s",
                      assessment.device.label)

    def _on_sandbox_report(self, event: Event) -> None:
        """A cage report is always newsworthy.

        Unlike an assessment, this is not a guess about what a device might
        do -- it is a record of what it did. Even the clean outcome matters,
        because the user watched a device get held for several seconds and
        is owed the reason it was let go. The exception is a pinned device
        coming out clean: the user already said it was theirs.
        """
        report = event.payload
        fp = report.device.fingerprint
        if fp in self._pinned_in_sandbox:
            self._pinned_in_sandbox.discard(fp)
            if report.verdict is Verdict.ALLOW:
                return
        try:
            self._queue.put_nowait(event.payload)
        except queue.Full:
            log.debug("notification queue full; dropping cage report")

    def _is_newsworthy(self, assessment: Assessment) -> bool:
        if assessment.verdict.value not in self.config.verdicts:
            return False
        return assessment.score >= self.config.min_score

    # -- delivery ----------------------------------------------------------
    def _run(self) -> None:
        while True:
            try:
                # The timeout is what lets a pending "N suppressed" digest go
                # out during a lull, instead of waiting for the next device.
                item = self._queue.get(timeout=5.0)
            except queue.Empty:
                self._flush_digest()
                continue
            if item is None:
                self._flush_digest()
                return
            try:
                self.deliver(item)
            except Exception:  # pragma: no cover - defensive
                log.exception("notification delivery failed")

    def deliver(self, item) -> str:
        """Apply the throttles and, if anything survives them, post the alert.

        Returns what it decided ("sent", "filtered", "repeat", "flood") so the
        caller can say so. Public because `usbsanity notify-test` calls it
        directly, to check the transport without standing up the bus and the
        worker thread.
        """
        if isinstance(item, tuple):
            assessment, enforced = item
            return self._deliver_assessment(assessment, enforced)
        if isinstance(item, HidReport):
            return self._deliver_report(item)
        if isinstance(item, StorageReport):
            return self._deliver_storage(item)
        return self._deliver_assessment(item)

    def _deliver_assessment(self, assessment: Assessment,
                            enforced: bool | None = None) -> str:
        if not self._is_newsworthy(assessment):
            # Normally filtered at intake; re-checked here because deliver()
            # is also a public entry point.
            return "filtered"
        summary, body, urgency, icon = render(
            assessment, self.enforcing if enforced is None else enforced)
        return self._announce(
            assessment.device, f"{assessment.verdict.value}:{assessment.score}",
            summary, body, urgency, icon,
            audit_fields={"verdict": assessment.verdict.value,
                          "score": assessment.score},
        )

    def _deliver_report(self, report: HidReport) -> str:
        summary, body, urgency, icon = render_hid_report(report)
        return self._announce(
            report.device, f"cage:{report.verdict.value}:{report.score}",
            summary, body, urgency, icon,
            # A caught injection is never dropped for being the sixth alert
            # this minute. The per-device cooldown still applies, so this
            # cannot itself become the flood.
            bypass_rate=urgency == "critical",
            audit_fields={"verdict": report.verdict.value, "score": report.score,
                          "keystrokes": len(report.keystrokes),
                          "contained": report.contained},
        )

    def _deliver_storage(self, report: StorageReport) -> str:
        summary, body, urgency, icon = render_storage_report(report)
        return self._announce(
            report.device, f"storage:{report.verdict.value}:{report.score}",
            summary, body, urgency, icon,
            bypass_rate=urgency == "critical",
            audit_fields={"verdict": report.verdict.value, "score": report.score,
                          "files": report.files_scanned,
                          "mounted": report.mounted},
        )

    def _announce(self, device, signature: str, summary: str, body: str,
                  urgency: str, icon: str, *, bypass_rate: bool = False,
                  audit_fields: dict | None = None) -> str:
        """The one path everything goes out through: throttle, post, record."""
        key = device.uid
        decision = self.throttle.check(key, signature, allow_flood=bypass_rate)

        if decision == "repeat":
            log.debug("suppressed repeat alert for %s (%s)", device.label, signature)
            return "repeat"
        if decision == "flood":
            self._suppressed += 1
            log.debug("rate-limited alert for %s (%d suppressed)",
                      device.label, self._suppressed)
            return "flood"

        timeout = (self.config.critical_timeout_ms if urgency == "critical"
                   else self.config.normal_timeout_ms)
        self._post(key, summary, body, urgency, icon, timeout)
        audit("notify.sent", uid=device.uid, label=device.label, urgency=urgency,
              **(audit_fields or {}))
        self._flush_digest()
        return "sent"

    def _post(self, key: str, summary: str, body: str, urgency: str,
              icon: str, timeout_ms: int) -> None:
        self._refresh_sessions()
        if not self.sessions:
            if not self._warned_no_session:
                self._warned_no_session = True
                log.warning("no desktop session to notify: %s", summary)
            return
        for session in self.sessions:
            cache_key = (session.uid, key)
            new_id = send(session, summary, body, urgency=urgency, icon=icon,
                          timeout_ms=timeout_ms,
                          replace_id=self._ids.get(cache_key, 0))
            if new_id:
                self._ids[cache_key] = new_id
                self._ids.move_to_end(cache_key)
                while len(self._ids) > REPLACE_CACHE:
                    self._ids.popitem(last=False)

    def _flush_digest(self) -> None:
        """Collapse everything the rate limiter ate into one bubble."""
        if not self._suppressed or not self.throttle.has_token():
            return
        count = self._suppressed
        self._suppressed = 0
        self.throttle.take_token()
        self._post(
            "__digest__",
            f"USB alerts suppressed: {count}",
            f"{count} further device alert{'s' if count > 1 else ''} were rate-limited.\n"
            "<i>usbsanity status — full detail in the log</i>",
            "low", "dialog-information", self.config.normal_timeout_ms,
        )
        audit("notify.digest", suppressed=count)
