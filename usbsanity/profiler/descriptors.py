"""Raw USB descriptor parser.

M1 can only read what the kernel exposes as flat sysfs attributes, and those
describe the *device* -- vendor, product, serial. They do not say what the
device can actually do. That lives one level down, in the interface
descriptors, and while a device is deauthorized the kernel creates no interface
nodes in sysfs at all (`/sys/bus/usb/devices/1-1:1.0` simply does not exist).

So at the exact moment it matters most -- device connected, driver not yet
bound, decision pending -- sysfs cannot tell a flash drive from a BadUSB.

The way through: `/sys/bus/usb/devices/<dev>/descriptors` holds the raw
descriptor bytes the kernel read during enumeration, *before* it consulted
authorization. It is populated for deauthorized devices. This module parses
those bytes itself.

Layout of the blob: an 18-byte device descriptor, then each configuration
descriptor followed by its interface, endpoint and class-specific descriptors,
concatenated. Every descriptor starts with its own length, so the whole thing
is walked by stepping `bLength` bytes at a time.
"""

import struct
from dataclasses import dataclass, field

from ..core.log import get_logger
from ..core.models import UsbConfiguration, UsbEndpoint, UsbInterface

log = get_logger("profiler.descriptors")

# Descriptor type codes (USB 2.0 spec, table 9-5, plus the HID class spec).
DT_DEVICE = 0x01
DT_CONFIG = 0x02
DT_STRING = 0x03
DT_INTERFACE = 0x04
DT_ENDPOINT = 0x05
DT_INTERFACE_ASSOCIATION = 0x0B
DT_HID = 0x21
DT_HID_REPORT = 0x22

DEVICE_DESCRIPTOR_LEN = 18
CONFIG_DESCRIPTOR_LEN = 9
INTERFACE_DESCRIPTOR_LEN = 9
ENDPOINT_DESCRIPTOR_LEN = 7


def bcd_to_str(value: int) -> str:
    """0x0200 -> '2.00', 0x0320 -> '3.20'. Binary-coded decimal, as USB uses."""
    return f"{value >> 8:x}.{(value >> 4) & 0xF:x}{value & 0xF:x}"


@dataclass(slots=True)
class DeviceDescriptor:
    """The 18-byte device descriptor: the device's own summary of itself."""

    usb_version: str
    device_class: int
    device_subclass: int
    device_protocol: int
    max_packet_size0: int
    vendor_id: str
    product_id: str
    bcd_device: str
    i_manufacturer: int      # string descriptor indexes; 0 means "no string"
    i_product: int
    i_serial: int
    num_configurations: int


@dataclass(slots=True)
class ParsedDescriptors:
    device: DeviceDescriptor | None = None
    configurations: list[UsbConfiguration] = field(default_factory=list)
    # Non-fatal problems. A device whose descriptors are malformed is itself
    # worth reporting, so these are kept rather than raised.
    errors: list[str] = field(default_factory=list)
    # (type, length) of descriptors we did not decode -- class-specific ones
    # such as video (0x24) or audio. Kept for reporting completeness.
    extra: list[tuple[int, int]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.device is not None and not self.errors


def _parse_device(chunk: bytes) -> DeviceDescriptor:
    (   _len, _type, bcd_usb, dclass, dsub, dproto, max_packet,
        vid, pid, bcd_dev, i_man, i_prod, i_ser, n_cfg,
    ) = struct.unpack("<BBHBBBBHHHBBBB", chunk[:DEVICE_DESCRIPTOR_LEN])
    return DeviceDescriptor(
        usb_version=bcd_to_str(bcd_usb),
        device_class=dclass,
        device_subclass=dsub,
        device_protocol=dproto,
        max_packet_size0=max_packet,
        vendor_id=f"{vid:04x}",
        product_id=f"{pid:04x}",
        bcd_device=bcd_to_str(bcd_dev),
        i_manufacturer=i_man,
        i_product=i_prod,
        i_serial=i_ser,
        num_configurations=n_cfg,
    )


def parse(blob: bytes) -> ParsedDescriptors:
    """Walk the descriptor blob and decode everything we understand.

    Deliberately forgiving: a malformed or hostile device should produce
    findings, not an exception that takes the daemon down. Anything that does
    not make sense is recorded in `errors` and the walk continues if it can.
    """
    result = ParsedDescriptors()
    if len(blob) < DEVICE_DESCRIPTOR_LEN:
        result.errors.append(f"blob too short for a device descriptor ({len(blob)} bytes)")
        return result

    current_config: UsbConfiguration | None = None
    current_interface: UsbInterface | None = None
    offset = 0

    while offset + 2 <= len(blob):
        length = blob[offset]
        dtype = blob[offset + 1]

        # A zero length would loop forever; a length past the end is a lie.
        if length == 0:
            result.errors.append(f"zero-length descriptor at offset {offset}")
            break
        if offset + length > len(blob):
            result.errors.append(
                f"descriptor at offset {offset} claims {length} bytes, "
                f"only {len(blob) - offset} remain"
            )
            break

        chunk = blob[offset:offset + length]

        if dtype == DT_DEVICE and length >= DEVICE_DESCRIPTOR_LEN:
            if result.device is None:
                result.device = _parse_device(chunk)
            else:
                result.errors.append(f"second device descriptor at offset {offset}")

        elif dtype == DT_CONFIG and length >= CONFIG_DESCRIPTOR_LEN:
            (_l, _t, _total, n_if, value, _i_cfg, attrs, max_power) = struct.unpack(
                "<BBHBBBBB", chunk[:CONFIG_DESCRIPTOR_LEN]
            )
            current_config = UsbConfiguration(
                value=value,
                num_interfaces=n_if,
                attributes=attrs,
                # bMaxPower is in 2 mA units (8 mA for SuperSpeed, but the
                # kernel's own sysfs uses 2 mA, so we match it).
                max_power_ma=max_power * 2,
            )
            result.configurations.append(current_config)
            current_interface = None

        elif dtype == DT_INTERFACE and length >= INTERFACE_DESCRIPTOR_LEN:
            (_l, _t, number, alt, n_ep, icls, isub, iproto, _i_if) = struct.unpack(
                "<BBBBBBBBB", chunk[:INTERFACE_DESCRIPTOR_LEN]
            )
            current_interface = UsbInterface(
                number=number, alt_setting=alt, cls=icls,
                subclass=isub, protocol=iproto, num_endpoints=n_ep,
            )
            if current_config is None:
                result.errors.append(
                    f"interface at offset {offset} outside any configuration"
                )
            else:
                current_config.interfaces.append(current_interface)

        elif dtype == DT_ENDPOINT and length >= ENDPOINT_DESCRIPTOR_LEN:
            (_l, _t, addr, attrs, max_packet, interval) = struct.unpack(
                "<BBBBHB", chunk[:ENDPOINT_DESCRIPTOR_LEN]
            )
            if current_interface is not None:
                current_interface.endpoints.append(
                    UsbEndpoint(address=addr, attributes=attrs,
                                max_packet_size=max_packet, interval=interval)
                )

        elif dtype == DT_HID and length >= 9:
            # bLength, bDescriptorType, bcdHID(2), bCountryCode,
            # bNumDescriptors, then [bDescriptorType, wDescriptorLength] each.
            sub_type = chunk[6]
            (report_len,) = struct.unpack("<H", chunk[7:9])
            if current_interface is not None and sub_type == DT_HID_REPORT:
                # We can only learn the report descriptor's *length* here. Its
                # contents need usbhid bound to the interface, which is exactly
                # what we are refusing to allow yet.
                current_interface.hid_report_length = report_len

        else:
            result.extra.append((dtype, length))

        offset += length

    if result.device is None:
        result.errors.append("no device descriptor found")
    return result
