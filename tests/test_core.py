"""Tests for M0 (core) and the parts of M1 that need no hardware."""

from usbsanity.core import (
    Assessment, EventBus, Finding, Severity, Topic, UsbDevice, UsbInterface,
)
from usbsanity.core.config import Config


def make_device(**kw) -> UsbDevice:
    base = dict(syspath="/sys/bus/usb/devices/1-1", devpath="1-1", busnum=1,
                devnum=4, vendor_id="1234", product_id="5678")
    return UsbDevice(**{**base, **kw})


class TestIdentity:
    def test_serial_backed_uid_is_portable(self):
        d = make_device(serial="ABC123")
        assert d.uid == "1234:5678:ABC123"

    def test_serialless_uid_falls_back_to_physical_port(self):
        # No serial means we can only identify "the thing in this port",
        # which is deliberately a weaker claim.
        assert make_device().uid == "1234:5678@1-1"


class TestCapabilities:
    def test_hid_plus_storage_is_composite(self):
        d = make_device(interfaces=[
            UsbInterface(0, 0, 0x03, 0x01, 0x01),
            UsbInterface(1, 0, 0x08, 0x06, 0x50),
        ])
        assert d.is_composite and d.has_keyboard and d.has_storage

    def test_plain_flash_drive_is_not_composite(self):
        d = make_device(interfaces=[UsbInterface(0, 0, 0x08, 0x06, 0x50)])
        assert not d.is_composite and not d.has_hid

    def test_mouse_is_hid_but_not_keyboard(self):
        d = make_device(interfaces=[UsbInterface(0, 0, 0x03, 0x01, 0x02)])
        assert d.has_hid and not d.has_keyboard

    def test_network_classes_are_recognised(self):
        for cls in (0x02, 0x0A, 0xE0):
            d = make_device(interfaces=[UsbInterface(0, 0, cls, 0, 0)])
            assert d.has_network, f"class {cls:#04x} should count as network"


class TestScoring:
    def test_score_is_the_sum_of_finding_weights(self):
        a = Assessment(device=make_device(), findings=[
            Finding("a", "A", Severity.LOW, "", 10),
            Finding("b", "B", Severity.HIGH, "", 25),
        ])
        assert a.score == 35
        assert a.max_severity is Severity.HIGH

    def test_score_saturates_at_100(self):
        a = Assessment(device=make_device(), findings=[
            Finding(str(i), "", Severity.HIGH, "", 40) for i in range(5)
        ])
        assert a.score == 100

    def test_empty_assessment_is_informational(self):
        assert Assessment(device=make_device()).max_severity is Severity.INFO


class TestEventBus:
    def test_glob_patterns_match(self):
        bus, seen = EventBus(), []
        bus.subscribe("device.*", lambda e: seen.append(e.topic))
        bus.publish(Topic.DEVICE_DETECTED)
        bus.publish(Topic.SANDBOX_KEYSTROKE)
        assert seen == [Topic.DEVICE_DETECTED]

    def test_one_broken_subscriber_does_not_block_the_rest(self):
        # A device must never get stuck mid-pipeline because a UI handler threw.
        bus, seen = EventBus(), []
        bus.subscribe("x", lambda e: (_ for _ in ()).throw(ValueError("boom")))
        bus.subscribe("x", lambda e: seen.append(1))
        bus.publish("x")
        assert seen == [1]

    def test_unsubscribe_stops_delivery(self):
        bus, seen = EventBus(), []
        handler = lambda e: seen.append(1)
        bus.subscribe("x", handler)
        bus.unsubscribe(handler)
        bus.publish("x")
        assert seen == []


class TestConfig:
    def test_partial_section_keeps_sibling_defaults(self):
        cfg = Config.from_dict({"interceptor": {"enforce": True}})
        assert cfg.interceptor.enforce is True
        assert cfg.interceptor.trust_preexisting is True  # untouched default

    def test_empty_config_is_safe_by_default(self):
        # Shipping default must never gate the bus without being asked.
        assert Config.from_dict({}).interceptor.enforce is False
