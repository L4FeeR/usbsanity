"""M3 -- analyzer: turn a profiled device into findings and a proposed verdict.

Subscribes to `device.profiled`, runs every rule in `rules.RULES`, and
publishes `device.analyzed` carrying an `Assessment`.

The verdict here is a *proposal*. M7 (policy) owns the final decision, because
that depends on the user's allow-list and preferences, which are not the
analyzer's business.
"""

from ..core.events import Event, EventBus, Topic
from ..core.log import audit, finding_records, get_logger
from ..core.models import Assessment, DeviceState, Severity, UsbDevice, Verdict
from .rules import RULES

log = get_logger("analyzer")

# Score boundaries. Kept as named constants so the thresholds are a stated
# policy rather than magic numbers buried in an if-chain.
BLOCK_AT = 70
INSPECT_AT = 35
PROMPT_AT = 15


def decide(device: UsbDevice, score: int) -> tuple[Verdict, str]:
    """Map a risk score to a proposed verdict, and say why in one sentence."""
    if score >= BLOCK_AT:
        return Verdict.BLOCK, (
            f"risk score {score} is at or above the block threshold ({BLOCK_AT})"
        )
    if score >= INSPECT_AT:
        return Verdict.INSPECT, (
            f"risk score {score} warrants behavioural analysis before access"
        )
    if score >= PROMPT_AT:
        return Verdict.PROMPT, (
            f"risk score {score} is low but not clean; ask the user"
        )
    # A device that can type is never waved through on descriptors alone.
    # Descriptors say what a device *may* do; only the keystroke cage (M4)
    # shows what it actually does, and typing is the capability this whole
    # project exists to contain.
    if device.has_keyboard:
        return Verdict.INSPECT, (
            "nothing suspicious in the descriptors, but the device can type, "
            "so its behaviour is checked before it is trusted"
        )
    return Verdict.ALLOW, f"risk score {score}: nothing of concern found"


def analyze(device: UsbDevice) -> Assessment:
    """Run every rule against one device and build its assessment."""
    findings = []
    for rule in RULES:
        try:
            finding = rule(device)
        except Exception:
            # A broken rule must not stop the others, and must never leave a
            # device un-assessed. It is logged loudly and skipped.
            log.exception("rule %s failed on %s", rule.__name__, device.label)
            continue
        if finding is not None:
            findings.append(finding)

    # Worst first, so the UI and the logs lead with what matters.
    findings.sort(key=lambda f: (f.severity, f.weight), reverse=True)

    assessment = Assessment(device=device, findings=findings)
    assessment.verdict, assessment.reason = decide(device, assessment.score)
    device.state = DeviceState.ANALYZED
    return assessment


class Analyzer:
    """Bus-driven wrapper around `analyze`."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus

    def register(self) -> None:
        self.bus.subscribe(Topic.DEVICE_PROFILED, self._on_profiled)

    def _on_profiled(self, event: Event) -> None:
        device: UsbDevice = event.payload
        assessment = analyze(device)

        level = log.warning if assessment.score >= INSPECT_AT else log.info
        level("assessed %s: score %d/100, %d finding(s) -> %s",
              device.label, assessment.score, len(assessment.findings),
              assessment.verdict.value.upper())
        for f in assessment.findings:
            if f.severity >= Severity.MEDIUM:
                log.warning("  [%s] %s (+%d)", str(f.severity).upper(), f.title, f.weight)

        audit("device.analyzed", uid=device.uid, label=device.label,
              score=assessment.score, verdict=assessment.verdict.value,
              findings=[f.id for f in assessment.findings],
              finding_detail=finding_records(assessment.findings))
        self.bus.publish(Topic.DEVICE_ANALYZED, assessment)
