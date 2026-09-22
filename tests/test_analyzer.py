"""Tests for M3 (analyzer).

Written against the synthetic samples, so the BadUSB detection is verified
with no attack hardware and no USB ports involved at all.
"""

from usbsanity.analyzer import BLOCK_AT, INSPECT_AT, analyze, decide
from usbsanity.analyzer import rules as rulemod
from usbsanity.analyzer import samples as S
from usbsanity.core.models import Severity, Verdict


def ids(assessment) -> set[str]:
    return {f.id for f in assessment.findings}


class TestAttackDevices:
    def test_badusb_is_blocked(self):
        a = analyze(S.badusb_flash_drive())
        assert a.verdict is Verdict.BLOCK
        assert "hid.storage_keyboard_composite" in ids(a)
        assert a.max_severity is Severity.CRITICAL

    def test_disguised_keyboard_is_blocked(self):
        a = analyze(S.disguised_keyboard())
        assert a.verdict is Verdict.BLOCK
        assert "hid.storage_branding_keyboard" in ids(a)

    def test_rogue_network_gadget_is_blocked(self):
        a = analyze(S.rogue_network_adapter())
        assert a.verdict is Verdict.BLOCK
        assert {"net.network_with_other_function", "sig.usb_gadget"} <= ids(a)

    def test_ducky_is_never_allowed(self):
        # Structurally a Ducky is just a keyboard, so descriptors alone cannot
        # condemn it. It must still never be waved through -- M4's cage is what
        # finally catches it.
        a = analyze(S.rubber_ducky())
        assert a.verdict is not Verdict.ALLOW


class TestGenuineDevices:
    def test_flash_drive_is_clean(self):
        a = analyze(S.normal_flash_drive())
        assert a.verdict is Verdict.ALLOW
        assert a.score == 0

    def test_genuine_keyboard_scores_zero_but_is_inspected(self):
        a = analyze(S.normal_keyboard())
        assert a.score == 0
        assert a.verdict is Verdict.INSPECT
        assert "hid.keyboard_present" in ids(a)

    def test_keyboard_mouse_receiver_is_not_treated_as_an_attack(self):
        # A legitimate composite HID device must not trip the BadUSB rules.
        a = analyze(S.keyboard_mouse_combo())
        assert a.score < BLOCK_AT
        assert "hid.storage_keyboard_composite" not in ids(a)
        assert "hid.keyboard_with_other_function" not in ids(a)


class TestRules:
    def test_storage_rule_needs_both_capabilities(self):
        assert rulemod.r_storage_keyboard_composite(S.normal_flash_drive()) is None
        assert rulemod.r_storage_keyboard_composite(S.rubber_ducky()) is None
        assert rulemod.r_storage_keyboard_composite(S.badusb_flash_drive()) is not None

    def test_storage_case_is_not_double_reported(self):
        # r_keyboard_with_other_function defers to the storage rule, which
        # scores the same situation higher.
        assert rulemod.r_keyboard_with_other_function(S.badusb_flash_drive()) is None

    def test_junk_serial_detected(self):
        assert rulemod.r_junk_serial(S.badusb_flash_drive()) is not None
        assert rulemod.r_junk_serial(S.normal_flash_drive()) is None

    def test_low_speed_storage_flagged(self):
        dev = S.badusb_flash_drive()
        dev.speed = "12"
        assert rulemod.r_storage_at_low_speed(dev) is not None

    def test_every_finding_explains_itself(self):
        # The UI has to answer "why was this blocked?", so no finding may ship
        # without a title and a human-readable detail.
        for name, (builder, _desc) in S.SAMPLES.items():
            for f in analyze(builder()).findings:
                assert f.title and len(f.detail) > 40, f"{name}: {f.id} lacks detail"
                assert f.id and f.weight >= 0

    def test_a_broken_rule_does_not_stop_the_others(self):
        def exploding_rule(dev):
            raise ValueError("boom")

        rulemod.RULES.append(exploding_rule)
        try:
            a = analyze(S.badusb_flash_drive())
            assert a.verdict is Verdict.BLOCK      # still assessed correctly
        finally:
            rulemod.RULES.remove(exploding_rule)


class TestVerdictThresholds:
    def test_score_boundaries(self):
        clean = S.normal_flash_drive()
        assert decide(clean, BLOCK_AT)[0] is Verdict.BLOCK
        assert decide(clean, INSPECT_AT)[0] is Verdict.INSPECT
        assert decide(clean, 15)[0] is Verdict.PROMPT
        assert decide(clean, 0)[0] is Verdict.ALLOW

    def test_a_device_that_can_type_is_never_auto_allowed(self):
        assert decide(S.normal_keyboard(), 0)[0] is Verdict.INSPECT

    def test_every_verdict_comes_with_a_reason(self):
        for score in (0, 20, 50, 90):
            _verdict, reason = decide(S.normal_flash_drive(), score)
            assert reason
