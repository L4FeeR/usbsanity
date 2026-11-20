"""Tests for the desktop notification layer.

Every test here runs with the transport stubbed out. The thing worth testing
is the restraint -- what does *not* get sent -- and that is pure logic.
"""

from usbsanity.analyzer import analyze
from usbsanity.analyzer import samples as S
from usbsanity.core.config import NotifyConfig
from usbsanity.core.events import EventBus, Topic
from usbsanity.core.models import Verdict
from usbsanity.notify.notifier import Notifier, Throttle, render


class Recorder:
    """Stands in for `_post`, capturing what would have reached the screen."""

    def __init__(self) -> None:
        self.posts: list[tuple[str, str, str]] = []

    def __call__(self, key, summary, body, urgency, icon, timeout_ms) -> None:
        self.posts.append((summary, body, urgency))


def make_notifier(**overrides) -> tuple[Notifier, Recorder]:
    config = NotifyConfig(**overrides)
    notifier = Notifier(EventBus(), config, enforcing=True)
    recorder = Recorder()
    notifier._post = recorder
    return notifier, recorder


class TestThrottle:
    def test_identical_repeat_inside_cooldown_is_dropped(self):
        t = Throttle(cooldown=300.0, max_per_minute=10)
        assert t.check("dev", "block:85", now=0.0) == "send"
        assert t.check("dev", "block:85", now=100.0) == "repeat"

    def test_repeat_is_allowed_again_after_the_cooldown(self):
        t = Throttle(cooldown=300.0, max_per_minute=10)
        assert t.check("dev", "block:85", now=0.0) == "send"
        assert t.check("dev", "block:85", now=301.0) == "send"

    def test_a_changed_verdict_beats_the_cooldown(self):
        # The device now looks different. That is news even if it is the same
        # device we just talked about.
        t = Throttle(cooldown=300.0, max_per_minute=10)
        assert t.check("dev", "prompt:20", now=0.0) == "send"
        assert t.check("dev", "block:85", now=1.0) == "send"

    def test_flood_of_distinct_devices_hits_the_ceiling(self):
        t = Throttle(cooldown=300.0, max_per_minute=3)
        results = [t.check(f"dev{i}", "block:85", now=0.0) for i in range(6)]
        assert results[:3] == ["send"] * 3
        assert results[3:] == ["flood"] * 3

    def test_bucket_refills_over_time(self):
        t = Throttle(cooldown=0.0, max_per_minute=2)
        assert t.check("a", "x", now=0.0) == "send"
        assert t.check("b", "x", now=0.0) == "send"
        assert t.check("c", "x", now=0.0) == "flood"
        # Two per minute means one token back after thirty seconds.
        assert t.check("c", "x", now=30.0) == "send"


class TestRelevance:
    def test_clean_device_is_not_announced(self):
        notifier, rec = make_notifier()
        assert notifier.deliver(analyze(S.normal_flash_drive())) == "filtered"
        assert rec.posts == []

    def test_badusb_is_announced_as_critical(self):
        notifier, rec = make_notifier()
        assessment = analyze(S.badusb_flash_drive())
        assert assessment.verdict is Verdict.BLOCK
        assert notifier.deliver(assessment) == "sent"
        assert len(rec.posts) == 1
        summary, body, urgency = rec.posts[0]
        assert urgency == "critical"
        assert "blocked" in summary
        assert "risk" in body

    def test_min_score_floor_is_respected(self):
        notifier, rec = make_notifier(min_score=101)
        assert notifier.deliver(analyze(S.badusb_flash_drive())) == "filtered"
        assert rec.posts == []

    def test_verdict_filter_excludes_allow(self):
        notifier, _ = make_notifier()
        assert notifier._is_newsworthy(analyze(S.normal_flash_drive())) is False

    def test_same_device_replugged_is_only_announced_once(self):
        notifier, rec = make_notifier()
        for _ in range(4):
            notifier.deliver(analyze(S.badusb_flash_drive()))
        assert len(rec.posts) == 1


class TestRendering:
    def test_observe_only_does_not_claim_to_have_blocked(self):
        assessment = analyze(S.badusb_flash_drive())
        summary, body, _urgency, _icon = render(assessment, enforcing=False)
        assert "blocked" not in summary
        assert "observe-only" in body

    def test_enforcing_offers_the_release_command(self):
        assessment = analyze(S.badusb_flash_drive())
        _summary, body, _urgency, _icon = render(assessment, enforcing=True)
        assert "usbsanity allow" in body

    def test_device_supplied_strings_cannot_inject_markup(self):
        dev = S.badusb_flash_drive()
        dev.product_name = "<b>Kingston</b> & co"
        summary, _body, _urgency, _icon = render(analyze(dev), enforcing=True)
        assert "<b>" not in summary
        assert "&amp;" in summary


class TestBusWiring:
    def test_analyzed_events_reach_the_notifier(self):
        bus = EventBus()
        notifier = Notifier(bus, NotifyConfig(), enforcing=True)
        bus.subscribe(Topic.DEVICE_ANALYZED, notifier._on_analyzed)

        bus.publish(Topic.DEVICE_ANALYZED, analyze(S.badusb_flash_drive()))
        bus.publish(Topic.DEVICE_ANALYZED, analyze(S.normal_flash_drive()))

        # Only the BadUSB was queued; the clean drive was filtered at intake.
        assert notifier._queue.qsize() == 1


class TestPolicyDecisions:
    def _decision(self, source, verdict=Verdict.BLOCK):
        from usbsanity.core.models import Decision
        a = analyze(S.badusb_flash_drive())
        return Decision(device=a.device, verdict=verdict, reason="r",
                        source=source, basis=a)

    def test_analyzer_decision_is_announced(self):
        from usbsanity.core.events import Event
        notifier, rec = make_notifier()
        notifier._on_decision(Event(Topic.POLICY_DECISION, self._decision("analyzer")))
        notifier.deliver(notifier._queue.get_nowait())
        assert rec.posts and rec.posts[0][2] == "critical"

    def test_rule_decision_stays_quiet(self):
        from usbsanity.core.events import Event
        notifier, _ = make_notifier()
        notifier._on_decision(Event(Topic.POLICY_DECISION, self._decision("rule")))
        assert notifier._queue.empty()
