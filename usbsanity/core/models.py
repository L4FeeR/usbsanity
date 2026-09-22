"""Core data model shared by every USBSanity module.

Everything that crosses a module boundary is one of these types. Modules never
pass raw sysfs paths or dicts to each other; they pass `UsbDevice`, `Finding`
and `Assessment` objects so the contract stays explicit and testable.
"""

import time
from dataclasses import dataclass, field, asdict
from enum import Enum, IntEnum
from typing import Any

# ---------------------------------------------------------------------------
# USB base class codes (USB-IF defined). Used all over the analyzer, so it
# lives here next to the interface model rather than in a separate table.
# ---------------------------------------------------------------------------
USB_CLASS_NAMES: dict[int, str] = {
    0x00: "Per-Interface",
    0x01: "Audio",
    0x02: "Communications",
    0x03: "HID",
    0x05: "Physical",
    0x06: "Image",
    0x07: "Printer",
    0x08: "Mass Storage",
    0x09: "Hub",
    0x0A: "CDC-Data",
    0x0B: "Smart Card",
    0x0D: "Content Security",
    0x0E: "Video",
    0x0F: "Personal Healthcare",
    0x10: "Audio/Video",
    0x11: "Billboard",
    0x12: "USB Type-C Bridge",
    0xDC: "Diagnostic",
    0xE0: "Wireless Controller",
    0xEF: "Miscellaneous",
    0xFE: "Application Specific",
    0xFF: "Vendor Specific",
}

# HID subclass / protocol pairs that the kernel will bind to a real keyboard
# or mouse driver without any further negotiation. A BadUSB almost always
# declares itself a boot keyboard, because that is what gets it typing fastest.
HID_SUBCLASS_BOOT = 0x01
HID_PROTOCOL_KEYBOARD = 0x01
HID_PROTOCOL_MOUSE = 0x02


class Severity(IntEnum):
    """Ordered so findings can be sorted and compared with `>`."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()


class Verdict(str, Enum):
    """What the policy engine decided to do with a device."""

    PENDING = "pending"
    ALLOW = "allow"
    BLOCK = "block"
    INSPECT = "inspect"   # hand to a sandbox module before deciding
    PROMPT = "prompt"     # ask the human


class DeviceState(str, Enum):
    """Where a device currently sits in the pipeline."""

    DETECTED = "detected"
    PROFILED = "profiled"
    ANALYZED = "analyzed"
    SANDBOXED = "sandboxed"
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    REMOVED = "removed"


@dataclass(slots=True)
class UsbEndpoint:
    """One endpoint descriptor: a data channel into or out of an interface."""

    address: int
    attributes: int
    max_packet_size: int
    interval: int

    @property
    def is_in(self) -> bool:
        """Direction bit 7: 1 = device-to-host."""
        return bool(self.address & 0x80)

    @property
    def transfer_type(self) -> str:
        return ("control", "isochronous", "bulk", "interrupt")[self.attributes & 0x03]

    @property
    def is_interrupt(self) -> bool:
        return (self.attributes & 0x03) == 0x03


@dataclass(slots=True)
class UsbInterface:
    """One interface descriptor, parsed out of the device's raw descriptors.

    We cannot read these from sysfs while a device is deauthorized -- the
    kernel only creates the `1-1:1.0` interface nodes once a driver is allowed
    to bind. M2 parses them straight out of `/sys/.../descriptors` instead.
    """

    number: int
    alt_setting: int
    cls: int
    subclass: int
    protocol: int
    num_endpoints: int = 0
    endpoints: list["UsbEndpoint"] = field(default_factory=list)
    # Length the HID descriptor claims for its report descriptor. The report
    # descriptor itself cannot be read while the device is unauthorized -- it
    # only appears in sysfs once usbhid has bound to the interface.
    hid_report_length: int = 0

    @property
    def class_name(self) -> str:
        return USB_CLASS_NAMES.get(self.cls, f"Unknown(0x{self.cls:02x})")

    @property
    def is_hid(self) -> bool:
        return self.cls == 0x03

    @property
    def is_keyboard(self) -> bool:
        return self.is_hid and self.protocol == HID_PROTOCOL_KEYBOARD

    @property
    def is_mouse(self) -> bool:
        return self.is_hid and self.protocol == HID_PROTOCOL_MOUSE

    @property
    def is_storage(self) -> bool:
        return self.cls == 0x08

    @property
    def is_network(self) -> bool:
        # CDC control, CDC data and wireless controllers can all carry an
        # ethernet-over-USB interface, which is how a device silently becomes
        # your default gateway and captures traffic.
        return self.cls in (0x02, 0x0A, 0xE0)

    @property
    def is_hub(self) -> bool:
        return self.cls == 0x09

    def describe(self) -> str:
        label = self.class_name
        if self.is_keyboard:
            label += " keyboard"
        elif self.is_mouse:
            label += " mouse"
        return f"if{self.number}: {label} " \
               f"({self.cls:02x}/{self.subclass:02x}/{self.protocol:02x})"


@dataclass(slots=True)
class UsbConfiguration:
    """One configuration descriptor and the interfaces it contains.

    Nearly every device has exactly one. More than one is worth noticing: a
    device can offer a harmless configuration and a second one that is not.
    """

    value: int                 # bConfigurationValue, what you write to switch to it
    num_interfaces: int        # what the descriptor CLAIMS to contain
    attributes: int
    max_power_ma: int
    interfaces: list[UsbInterface] = field(default_factory=list)

    @property
    def self_powered(self) -> bool:
        return bool(self.attributes & 0x40)

    @property
    def remote_wakeup(self) -> bool:
        return bool(self.attributes & 0x20)

    @property
    def interface_count_matches(self) -> bool:
        """Does the claimed interface count match what is actually present?

        Counting distinct interface numbers, since alternate settings of the
        same interface are not separate interfaces.
        """
        return len({i.number for i in self.interfaces}) == self.num_interfaces


@dataclass(slots=True)
class UsbDevice:
    """A physical USB device as USBSanity sees it.

    `syspath` is the authority for everything -- it is what we write to in
    order to authorize or block, and it is stable for the lifetime of the
    device being plugged in.
    """

    syspath: str
    devpath: str              # kernel port path, e.g. "1-1.2"
    busnum: int
    devnum: int
    vendor_id: str            # lowercase hex, no prefix: "046d"
    product_id: str           # lowercase hex, no prefix: "c52b"

    vendor_name: str = ""
    product_name: str = ""
    serial: str | None = None

    device_class: int = 0
    device_subclass: int = 0
    device_protocol: int = 0
    bcd_device: str = ""      # firmware/release version, e.g. "01.00"
    usb_version: str = ""     # e.g. "2.00"
    speed: str = ""           # "1.5", "12", "480", "5000" (Mbps)
    max_power_ma: int = 0
    num_configurations: int = 1

    # Flattened interfaces of the active configuration -- the common case, and
    # what the analyzer reads. Filled by M2; empty until then.
    interfaces: list[UsbInterface] = field(default_factory=list)
    configurations: list[UsbConfiguration] = field(default_factory=list)
    # Set when the descriptor blob could not be parsed. A device whose own
    # descriptors are malformed is itself a finding, so this is not discarded.
    profile_error: str | None = None

    authorized: bool = False
    state: DeviceState = DeviceState.DETECTED
    first_seen: float = field(default_factory=time.time)
    # True for devices that were already plugged in when the daemon started.
    # These are trusted implicitly so we can never lock the user out of their
    # own machine by deauthorizing the keyboard they are typing on.
    preexisting: bool = False

    # -- identity ----------------------------------------------------------
    @property
    def vid_pid(self) -> str:
        return f"{self.vendor_id}:{self.product_id}"

    @property
    def uid(self) -> str:
        """Stable identity used by the policy engine's allowlist.

        Serial numbers are the only field a user can pin against with any
        confidence, so a device that reports one is identified by it. A device
        with no serial falls back to its physical port, which means "the thing
        in this port" rather than "this device" -- deliberately weaker.
        """
        if self.serial:
            return f"{self.vid_pid}:{self.serial}"
        return f"{self.vid_pid}@{self.devpath}"

    @property
    def label(self) -> str:
        name = " ".join(p for p in (self.vendor_name, self.product_name) if p)
        return name or self.vid_pid

    # -- capability summary, used by the analyzer and the UI ---------------
    @property
    def profiled(self) -> bool:
        """True once M2 has read the descriptors (successfully or not)."""
        return bool(self.interfaces or self.configurations or self.profile_error)

    @property
    def is_composite(self) -> bool:
        """More than one distinct interface class = composite device."""
        return len({i.cls for i in self.interfaces}) > 1

    @property
    def has_keyboard(self) -> bool:
        return any(i.is_keyboard for i in self.interfaces)

    @property
    def has_hid(self) -> bool:
        return any(i.is_hid for i in self.interfaces)

    @property
    def has_storage(self) -> bool:
        return any(i.is_storage for i in self.interfaces)

    @property
    def has_network(self) -> bool:
        return any(i.is_network for i in self.interfaces)

    @property
    def is_hub(self) -> bool:
        return self.device_class == 0x09 or any(i.is_hub for i in self.interfaces)

    @property
    def class_summary(self) -> str:
        if not self.interfaces:
            return USB_CLASS_NAMES.get(self.device_class, "Unknown")
        seen: list[str] = []
        for i in self.interfaces:
            if i.class_name not in seen:
                seen.append(i.class_name)
        return " + ".join(seen)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["uid"] = self.uid
        d["label"] = self.label
        d["vid_pid"] = self.vid_pid
        d["class_summary"] = self.class_summary
        d["is_composite"] = self.is_composite
        d["state"] = self.state.value
        return d


@dataclass(slots=True)
class Finding:
    """One thing the analyzer noticed. Findings carry their own weight so the
    risk score is just a sum -- no hidden scoring table elsewhere."""

    id: str                       # stable slug, e.g. "hid.storage_composite"
    title: str
    severity: Severity
    detail: str
    weight: int = 0               # contribution to the 0-100 risk score
    attack: list[str] = field(default_factory=list)   # MITRE ATT&CK IDs

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


@dataclass(slots=True)
class Assessment:
    """The analyzer's output for one device."""

    device: UsbDevice
    findings: list[Finding] = field(default_factory=list)
    verdict: Verdict = Verdict.PENDING
    reason: str = ""

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.findings))

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "verdict": self.verdict.value,
            "reason": self.reason,
            "score": self.score,
            "max_severity": str(self.max_severity),
        }
