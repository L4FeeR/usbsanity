"""Tests for M2 (profiler).

Descriptor blobs are built byte by byte here, so the parser is tested against
exactly the input it claims to handle -- including malformed input, which is
the case that matters: a hostile device controls these bytes completely.
"""

import struct

from usbsanity.profiler.descriptors import bcd_to_str, parse


def device_desc(vid=0x0781, pid=0x5581, dclass=0x00, n_cfg=1, bcd_usb=0x0200) -> bytes:
    return struct.pack("<BBHBBBBHHHBBBB", 18, 1, bcd_usb, dclass, 0, 0, 64,
                       vid, pid, 0x0100, 1, 2, 3, n_cfg)


def config_desc(n_if=1, value=1, total=9, max_power=50) -> bytes:
    return struct.pack("<BBHBBBBB", 9, 2, total, n_if, value, 0, 0xA0, max_power)


def iface_desc(number=0, alt=0, n_ep=1, cls=0x08, sub=0x06, proto=0x50) -> bytes:
    return struct.pack("<BBBBBBBBB", 9, 4, number, alt, n_ep, cls, sub, proto, 0)


def endpoint_desc(addr=0x81, attrs=0x02, packet=512, interval=0) -> bytes:
    return struct.pack("<BBBBHB", 7, 5, addr, attrs, packet, interval)


def hid_desc(report_len=65) -> bytes:
    return struct.pack("<BBHBBBH", 9, 0x21, 0x0111, 0, 1, 0x22, report_len)


class TestBcd:
    def test_usb_2_0(self):
        assert bcd_to_str(0x0200) == "2.00"

    def test_usb_3_2(self):
        assert bcd_to_str(0x0320) == "3.20"


class TestWellFormed:
    def test_device_fields_are_decoded(self):
        r = parse(device_desc())
        assert r.device is not None
        assert r.device.vendor_id == "0781"
        assert r.device.product_id == "5581"
        assert r.device.usb_version == "2.00"

    def test_flash_drive_shape(self):
        blob = device_desc() + config_desc() + iface_desc() + endpoint_desc()
        r = parse(blob)
        assert r.ok
        assert len(r.configurations) == 1
        cfg = r.configurations[0]
        assert cfg.max_power_ma == 100          # bMaxPower is in 2 mA units
        assert len(cfg.interfaces) == 1
        iface = cfg.interfaces[0]
        assert iface.is_storage and not iface.is_hid
        assert len(iface.endpoints) == 1
        assert iface.endpoints[0].is_in

    def test_badusb_shape_is_recovered(self):
        # The case the whole project exists to catch: storage + keyboard.
        blob = (device_desc() + config_desc(n_if=2)
                + iface_desc(number=0, cls=0x08, sub=0x06, proto=0x50) + endpoint_desc()
                + iface_desc(number=1, cls=0x03, sub=0x01, proto=0x01)
                + hid_desc() + endpoint_desc(addr=0x82, attrs=0x03, packet=8))
        r = parse(blob)
        assert r.ok
        ifaces = r.configurations[0].interfaces
        assert any(i.is_storage for i in ifaces)
        assert any(i.is_keyboard for i in ifaces)

    def test_hid_report_length_is_captured(self):
        blob = (device_desc() + config_desc()
                + iface_desc(cls=0x03, sub=0x01, proto=0x01) + hid_desc(report_len=745))
        assert r_iface(blob).hid_report_length == 745

    def test_alternate_settings_kept_separate(self):
        blob = (device_desc() + config_desc()
                + iface_desc(number=0, alt=0) + iface_desc(number=0, alt=1))
        cfg = parse(blob).configurations[0]
        assert len(cfg.interfaces) == 2
        # Alternate settings are not extra interfaces, so the count still matches.
        assert cfg.interface_count_matches

    def test_unknown_class_descriptors_are_recorded_not_dropped(self):
        video_specific = struct.pack("<BBB", 3, 0x24, 0x01)
        blob = device_desc() + config_desc() + iface_desc() + video_specific
        r = parse(blob)
        assert (0x24, 3) in r.extra


def r_iface(blob):
    return parse(blob).configurations[0].interfaces[0]


class TestMalformed:
    def test_empty_blob(self):
        r = parse(b"")
        assert not r.ok and r.device is None

    def test_zero_length_descriptor_does_not_hang(self):
        # A zero bLength would make a naive walker loop forever.
        blob = device_desc() + b"\x00\x02"
        r = parse(blob)
        assert any("zero-length" in e for e in r.errors)

    def test_descriptor_longer_than_remaining_bytes(self):
        blob = device_desc() + struct.pack("<BB", 200, 2)
        r = parse(blob)
        assert any("claims 200 bytes" in e for e in r.errors)
        assert r.device is not None          # what parsed before it is kept

    def test_truncated_device_descriptor(self):
        r = parse(device_desc()[:10])
        assert not r.ok
        assert any("too short" in e for e in r.errors)

    def test_interface_outside_any_configuration(self):
        r = parse(device_desc() + iface_desc())
        assert any("outside any configuration" in e for e in r.errors)

    def test_lying_interface_count_is_detectable(self):
        # Descriptor claims 3 interfaces but supplies 1.
        blob = device_desc() + config_desc(n_if=3) + iface_desc()
        cfg = parse(blob).configurations[0]
        assert not cfg.interface_count_matches
