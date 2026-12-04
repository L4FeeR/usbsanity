"""Tests for M7: the rules file, and the order the engine applies things in.

The ordering is the security argument -- a pin never beats an analyzer block,
a pinned keyboard is still caged -- so most of these pin that order down.
"""

import json
import os

import pytest

from usbsanity.analyzer import analyze
from usbsanity.analyzer import samples as S
from usbsanity.core.config import Config
from usbsanity.core.events import EventBus, Topic
from usbsanity.core.models import Assessment, HidReport, Verdict
from usbsanity.policy import (
    ALLOW, BLOCK, PolicyEngine, PolicyError, PolicyStore, Rule, read_pending,
)


@pytest.fixture
def config(tmp_path):
    cfg = Config()
    cfg.policy.rules_path = str(tmp_path / "policy.json")
    cfg.policy.pending_path = str(tmp_path / "pending.json")
    return cfg


def make_engine(config, enforcing=True, **kw):
    bus = EventBus()
    decisions = []
    bus.subscribe(Topic.POLICY_DECISION, lambda e: decisions.append(e.payload))
    engine = PolicyEngine(bus, config, enforcing=enforcing, **kw)
    engine.register()
    return engine, bus, decisions


def prompt_device():
    """Something the analyzer cannot clear and cannot condemn."""
    dev = S.normal_flash_drive()
    return Assessment(device=dev, verdict=Verdict.PROMPT, reason="odd descriptors")


# -- the store ---------------------------------------------------------------
class TestStore:
    def test_round_trip(self, config):
        store = PolicyStore(config.policy.rules_path)
        dev = S.normal_flash_drive()
        rule = store.add(Rule.for_device(dev, ALLOW))
        again = PolicyStore(config.policy.rules_path)
        assert again.match(dev).id == rule.id

    def test_model_rule_cannot_allow(self):
        with pytest.raises(PolicyError):
            Rule.for_model("0781:5567", ALLOW)

    def test_hand_edited_model_allow_is_ignored(self, config, tmp_path):
        path = tmp_path / "policy.json"
        path.write_text(json.dumps({"rules": [{
            "id": "x", "action": "allow", "scope": "model", "vid_pid": "0781:5567"}]}))
        os.chmod(path, 0o644)
        assert PolicyStore(path).match(S.normal_flash_drive()) is None

    def test_world_writable_file_is_not_believed(self, config):
        store = PolicyStore(config.policy.rules_path)
        store.add(Rule.for_device(S.normal_flash_drive(), ALLOW))
        os.chmod(config.policy.rules_path, 0o666)
        assert PolicyStore(config.policy.rules_path).rules == []

    def test_unprofiled_device_cannot_be_pinned(self):
        dev = S.normal_flash_drive()
        dev.interfaces, dev.configurations = [], []
        with pytest.raises(PolicyError):
            Rule.for_device(dev, ALLOW)

    def test_pin_does_not_follow_a_device_that_grew_a_keyboard(self, config):
        store = PolicyStore(config.policy.rules_path)
        store.add(Rule.for_device(S.normal_flash_drive(), ALLOW))
        evil = S.normal_flash_drive()
        evil.interfaces = evil.interfaces + [S._keyboard(1)]
        evil.configurations[0].interfaces = evil.interfaces
        assert store.match(evil) is None

    def test_pin_survives_moving_ports(self, config):
        store = PolicyStore(config.policy.rules_path)
        store.add(Rule.for_device(S.normal_flash_drive(), ALLOW))
        moved = S.normal_flash_drive()
        moved.devpath, moved.syspath = "3-4", "/sys/bus/usb/devices/3-4"
        assert store.match(moved) is not None

    def test_block_beats_allow(self, config):
        store = PolicyStore(config.policy.rules_path)
        dev = S.normal_flash_drive()
        store.add(Rule.for_device(dev, ALLOW))
        store.add(Rule.for_model(dev.vid_pid, BLOCK))
        assert store.match(dev).action == BLOCK

    def test_re_adding_replaces(self, config):
        store = PolicyStore(config.policy.rules_path)
        dev = S.normal_flash_drive()
        store.add(Rule.for_device(dev, ALLOW))
        store.add(Rule.for_device(dev, BLOCK))
        assert [r.action for r in store.rules] == [BLOCK]


# -- arrival decisions -------------------------------------------------------
class TestArrival:
    def test_clean_device_is_allowed(self, config):
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(S.normal_flash_drive()))
        assert d.verdict is Verdict.ALLOW and d.source == "analyzer"

    def test_keyboard_goes_to_the_cage(self, config):
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(S.normal_keyboard()))
        assert (d.verdict, d.sandbox) == (Verdict.INSPECT, "hid")

    def test_keyboard_is_held_when_the_cage_is_off(self, config):
        config.sandbox.enabled = False
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(S.normal_keyboard()))
        assert d.verdict is Verdict.PROMPT

    def test_pin_never_overrides_an_analyzer_block(self, config):
        dev = S.badusb_flash_drive()
        PolicyStore(config.policy.rules_path).add(Rule.for_device(dev, ALLOW))
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(dev))
        assert d.verdict is Verdict.BLOCK
        assert "never overrides" in d.reason

    def test_pin_resolves_a_prompt(self, config):
        a = prompt_device()
        PolicyStore(config.policy.rules_path).add(Rule.for_device(a.device, ALLOW))
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(a)
        assert (d.verdict, d.source) == (Verdict.ALLOW, "rule")

    def test_pinned_keyboard_is_still_caged(self, config):
        dev = S.normal_keyboard()
        PolicyStore(config.policy.rules_path).add(Rule.for_device(dev, ALLOW))
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(dev))
        assert (d.verdict, d.sandbox) == (Verdict.INSPECT, "hid")

    def test_pin_skips_cage_when_configured(self, config):
        config.policy.pin_skips_cage = True
        dev = S.normal_keyboard()
        PolicyStore(config.policy.rules_path).add(Rule.for_device(dev, ALLOW))
        engine, *_ = make_engine(config)
        assert engine.decide_arrival(analyze(dev)).verdict is Verdict.ALLOW

    def test_model_block_beats_a_clean_analysis(self, config):
        dev = S.normal_flash_drive()
        PolicyStore(config.policy.rules_path).add(Rule.for_model(dev.vid_pid, BLOCK))
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(dev))
        assert (d.verdict, d.source) == (Verdict.BLOCK, "rule")

    def test_drive_is_scanned_when_storage_inspection_is_on(self, config):
        config.sandbox.inspect_storage = True
        engine, *_ = make_engine(config)
        d = engine.decide_arrival(analyze(S.normal_flash_drive()))
        assert (d.verdict, d.sandbox) == (Verdict.INSPECT, "storage")

    def test_record_payload_only_when_asked(self, config):
        engine, *_ = make_engine(config)
        assert not engine.decide_arrival(analyze(S.badusb_flash_drive())).record_payload
        config.sandbox.cage_blocked_hid = True
        assert engine.decide_arrival(analyze(S.badusb_flash_drive())).record_payload


# -- reports, holding, and re-deciding ---------------------------------------
class TestHolding:
    def test_prompt_is_held_and_listed(self, config):
        engine, bus, decisions = make_engine(config)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        assert decisions[-1].verdict is Verdict.PROMPT
        assert [p["devpath"] for p in read_pending(config.policy.pending_path)] \
            == [a.device.devpath]

    def test_observe_only_holds_nothing(self, config):
        engine, bus, decisions = make_engine(config, enforcing=False)
        bus.publish(Topic.DEVICE_ANALYZED, prompt_device())
        assert decisions and not engine.held
        assert read_pending(config.policy.pending_path) == []

    def test_unplugging_clears_the_hold(self, config):
        engine, bus, _ = make_engine(config)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        bus.publish(Topic.DEVICE_REMOVED, a.device)
        assert not engine.held
        assert read_pending(config.policy.pending_path) == []

    def test_rule_added_later_releases_a_held_device(self, config):
        engine, bus, decisions = make_engine(config)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        PolicyStore(config.policy.rules_path).add(Rule.for_device(a.device, ALLOW))
        engine.tick()
        assert (decisions[-1].verdict, decisions[-1].stage) == (Verdict.ALLOW, "rule")
        assert not engine.held

    def test_block_rule_added_later_blocks_a_held_device(self, config):
        engine, bus, decisions = make_engine(config)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        PolicyStore(config.policy.rules_path).add(Rule.for_device(a.device, BLOCK))
        engine.tick()
        assert decisions[-1].verdict is Verdict.BLOCK and not engine.held

    def test_pin_on_a_held_keyboard_sends_it_to_the_cage(self, config):
        config.sandbox.enabled = False      # so the keyboard is held, not caged
        engine, bus, decisions = make_engine(config)
        dev = S.normal_keyboard()
        bus.publish(Topic.DEVICE_ANALYZED, analyze(dev))
        config.sandbox.enabled = True
        PolicyStore(config.policy.rules_path).add(Rule.for_device(dev, ALLOW))
        engine.tick()
        assert (decisions[-1].verdict, decisions[-1].sandbox) == (Verdict.INSPECT, "hid")

    def test_hand_release_is_noticed_without_re_executing(self, config):
        released = set()
        engine, bus, decisions = make_engine(
            config, is_authorized=lambda p: p in released)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        count = len(decisions)
        released.add(a.device.syspath)
        engine.tick()
        assert not engine.held and len(decisions) == count

    def test_user_command_decides_a_held_device(self, config):
        engine, bus, decisions = make_engine(config)
        a = prompt_device()
        bus.publish(Topic.DEVICE_ANALYZED, a)
        bus.publish(Topic.USER_COMMAND, {"action": "block", "devpath": a.device.devpath})
        assert (decisions[-1].verdict, decisions[-1].source) == (Verdict.BLOCK, "user")
        assert not engine.held

    def test_cage_prompt_is_held(self, config):
        engine, bus, decisions = make_engine(config)
        report = HidReport(device=S.normal_keyboard(), verdict=Verdict.PROMPT,
                           reason="hostile text at human speed")
        bus.publish(Topic.SANDBOX_REPORT, report)
        assert decisions[-1].stage == "cage" and engine.held

    def test_blocked_on_arrival_report_stays_blocked(self, config):
        engine, *_ = make_engine(config)
        report = HidReport(device=S.rubber_ducky(), verdict=Verdict.ALLOW,
                           blocked_on_arrival=True)
        assert engine.decide_report(report).verdict is Verdict.BLOCK


class TestUnguarded:
    def test_device_on_an_unguarded_bus_is_never_listed_as_held(self, config):
        engine, bus, decisions = make_engine(config, guards=lambda dev: False)
        bus.publish(Topic.DEVICE_ANALYZED, prompt_device())
        assert decisions[-1].verdict is Verdict.PROMPT
        assert not decisions[-1].enforced
        assert not engine.held


class TestAuthorizerTrust:
    def test_trust_matches_across_symlinked_and_real_paths(self, tmp_path):
        from usbsanity.interceptor import Authorizer
        real = tmp_path / "devices" / "5-1"
        real.mkdir(parents=True)
        link = tmp_path / "5-1"
        link.symlink_to(real)
        auth = Authorizer(enforce=False)
        auth.trust(str(link))
        assert auth.is_trusted(str(real))
        auth.forget(str(real))
        assert not auth.is_trusted(str(link))

    def test_guards_follows_the_bus_list(self):
        from usbsanity.interceptor import Authorizer
        auth = Authorizer(enforce=False, buses=["usb7"])
        dev = S.normal_flash_drive()
        dev.busnum = 5
        assert not auth.guards(dev)
        dev.busnum = 7
        assert auth.guards(dev)


class TestCompanionHubs:
    """A controller exposes two root hubs; guarding one and not the other
    leaves the half a keystroke injector lands on wide open."""

    def _fake_topology(self, monkeypatch):
        from pathlib import Path
        from usbsanity.interceptor import authorization as A
        # usb7+usb8 are one controller, usb3+usb4 another.
        controller = {"usb7": "ctrlA", "usb8": "ctrlA",
                      "usb3": "ctrlB", "usb4": "ctrlB"}
        hubs = [Path(f"/sys/bus/usb/devices/{n}") for n in controller]
        monkeypatch.setattr(A, "root_hubs", lambda: hubs)
        monkeypatch.setattr(A, "_controller_of", lambda h: controller[h.name])
        return A

    def test_finds_the_other_half_of_a_controller(self, monkeypatch):
        A = self._fake_topology(monkeypatch)
        assert A.companion_hubs(["usb7"]) == ["usb8"]
        assert A.companion_hubs(["usb3"]) == ["usb4"]

    def test_both_halves_guarded_leaves_no_straggler(self, monkeypatch):
        A = self._fake_topology(monkeypatch)
        assert A.companion_hubs(["usb7", "usb8"]) == []

    def test_a_bus_with_no_companion_is_fine(self, monkeypatch):
        from pathlib import Path
        from usbsanity.interceptor import authorization as A
        hubs = [Path("/sys/bus/usb/devices/usb1")]
        monkeypatch.setattr(A, "root_hubs", lambda: hubs)
        monkeypatch.setattr(A, "_controller_of", lambda h: "solo")
        assert A.companion_hubs(["usb1"]) == []


class TestMonitorResilience:
    def test_a_faulty_uevent_never_kills_the_monitor(self):
        """_on_uevent is the top frame of pyudev's observer thread; an
        exception escaping it stops detection while the daemon looks alive."""
        from usbsanity.core.events import EventBus
        from usbsanity.interceptor.monitor import DeviceMonitor

        class Boom:
            sys_path = "/sys/devices/x"

            @property
            def action(self):
                raise RuntimeError("corrupt uevent")

        monitor = DeviceMonitor(EventBus())
        monitor._on_uevent(Boom())  # must swallow, not raise


# -- the machine's own hardware ------------------------------------------------
class TestInternalDevices:
    """Blocking mode must never hold the built-in keyboard -- e.g. when it
    re-enumerates after suspend and arrives as a stranger on a guarded bus."""

    def test_internal_keyboard_is_allowed_not_caged(self, config):
        engine, _, _ = make_engine(config)
        kb = S.normal_keyboard()
        kb.removable = "fixed"
        d = engine.decide_arrival(analyze(kb))
        assert d.verdict is Verdict.ALLOW and d.source == "internal"

    def test_even_over_an_analyzer_block(self, config):
        engine, _, _ = make_engine(config)
        odd = S.badusb_flash_drive()
        odd.removable = "fixed"                      # wired inside: not a dropped stick
        assert engine.decide_arrival(analyze(odd)).verdict is Verdict.ALLOW

    def test_an_explicit_block_rule_still_wins(self, config):
        engine, _, _ = make_engine(config)
        kb = S.normal_keyboard()
        kb.removable = "fixed"
        engine.store.add(Rule.for_model(kb.vid_pid, BLOCK))
        assert engine.decide_arrival(analyze(kb)).verdict is Verdict.BLOCK

    def test_removable_ports_get_no_pass(self, config):
        engine, _, _ = make_engine(config)
        for removable in ("removable", "unknown", ""):
            kb = S.normal_keyboard()
            kb.removable = removable
            d = engine.decide_arrival(analyze(kb))
            assert d.source != "internal" and d.verdict is not Verdict.ALLOW, removable

    def test_switch_off(self, config):
        config.interceptor.trust_internal = False
        engine, _, _ = make_engine(config)
        kb = S.normal_keyboard()
        kb.removable = "fixed"
        assert engine.decide_arrival(analyze(kb)).source != "internal"

    def test_read_from_sysfs(self, tmp_path):
        from usbsanity.interceptor.monitor import basic_device
        dev = tmp_path / "3-4"
        dev.mkdir()
        for name, value in {"idVendor": "0b05", "idProduct": "19b6", "busnum": "3",
                            "devnum": "4", "removable": "fixed"}.items():
            (dev / name).write_text(value + "\n")
        d = basic_device(dev)
        assert d.removable == "fixed" and d.internal
