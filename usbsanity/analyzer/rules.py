"""M3 -- the detection rules.

Each rule is a plain function: it takes a profiled `UsbDevice` and returns a
`Finding` if it has something to say, or `None`. They are independent, so a
rule can be read, tested and explained on its own, and adding one means adding
a function and putting it in `RULES`.

Every finding carries its own weight, so the risk score is just their sum --
there is no scoring table hidden anywhere else. That is what lets the UI answer
"why was this blocked?" with the actual reasons rather than a number.

Weighting policy: structural findings (what the descriptors say the device can
*do*) carry the heavy weights, because firmware cannot hide them while still
working. Identity findings (vendor IDs, names, serials) are spoofable, so they
only ever nudge the score.
"""

from collections.abc import Callable

from ..core.models import Finding, Severity, UsbDevice
from . import signatures as sig

Rule = Callable[[UsbDevice], Finding | None]


# ---------------------------------------------------------------------------
# Structural rules -- the ones that actually catch BadUSB
# ---------------------------------------------------------------------------

def r_storage_keyboard_composite(dev: UsbDevice) -> Finding | None:
    """A device that is both a disk and a keyboard.

    This is the BadUSB signature. There is no legitimate product that needs to
    be both: the storage gets it plugged in and trusted, the keyboard runs the
    payload. Nothing else in this file matters as much as this rule.
    """
    if not (dev.has_storage and dev.has_keyboard):
        return None
    return Finding(
        id="hid.storage_keyboard_composite",
        title="Flash drive that can also type",
        severity=Severity.CRITICAL,
        detail=(
            "This device declares both a mass-storage interface and a keyboard "
            "interface. A real flash drive has no reason to contain a keyboard. "
            "This is the classic BadUSB layout: the storage makes it look "
            "ordinary, and the keyboard types commands the moment it is trusted."
        ),
        weight=70,
        attack=["T1200", "T1091"],
    )


def r_keyboard_with_other_function(dev: UsbDevice) -> Finding | None:
    """A keyboard hidden inside something that is not storage."""
    if not dev.has_keyboard or dev.has_storage:
        return None  # the storage case is covered, and scored higher, above
    others = sorted({
        i.class_name for i in dev.interfaces if not i.is_hid and not i.is_hub
    })
    if not others:
        return None
    return Finding(
        id="hid.keyboard_with_other_function",
        title=f"Keyboard combined with: {', '.join(others)}",
        severity=Severity.HIGH,
        detail=(
            f"Besides a keyboard, this device also presents: {', '.join(others)}. "
            "A keyboard bundled into an unrelated peripheral is a common way to "
            "smuggle one in, because the other function explains why it was "
            "plugged in at all."
        ),
        weight=50,
        attack=["T1200"],
    )


def r_storage_branding_keyboard(dev: UsbDevice) -> Finding | None:
    """Something that presents itself as a flash drive, but types."""
    if not dev.has_keyboard:
        return None
    why = sig.is_storage_branded(dev.vendor_id, dev.vendor_name, dev.product_name)
    if why is None:
        return None
    return Finding(
        id="hid.storage_branding_keyboard",
        title="Claims to be a flash drive, but declares a keyboard",
        severity=Severity.CRITICAL,
        detail=(
            f"The device identifies itself as storage ({why}), yet the only "
            "thing it can actually do is type. A disguised HID injector looks "
            "exactly like this: familiar branding on the outside, keyboard on "
            "the inside."
        ),
        weight=65,
        attack=["T1200"],
    )


def r_network_with_other_function(dev: UsbDevice) -> Finding | None:
    """A network adapter bolted onto a device that is something else."""
    if not dev.has_network:
        return None
    others = sorted({
        i.class_name for i in dev.interfaces if not i.is_network and not i.is_hub
    })
    if not others:
        return None
    return Finding(
        id="net.network_with_other_function",
        title=f"Network adapter combined with: {', '.join(others)}",
        severity=Severity.HIGH,
        detail=(
            "This device adds a network interface alongside another function. "
            "A rogue USB network adapter can make itself the system's preferred "
            "route and read or redirect traffic, which is why attack tools "
            "present one while pretending to be something harmless."
        ),
        weight=45,
        attack=["T1200", "T1557"],
    )


def r_lone_network_adapter(dev: UsbDevice) -> Finding | None:
    """A plain USB ethernet/wireless adapter. Usually genuine -- just noted."""
    if not dev.has_network:
        return None
    # Not `is_composite`: a CDC ethernet adapter is *always* two interfaces,
    # a control one and a data one, because the spec says so. Treating that
    # as "composite" made this rule skip the single most common network
    # adapter layout there is, so a USB ethernet dongle -- including a
    # phone in RNDIS mode, which is how the BadUSB MITM attack presents --
    # matched neither network rule and scored nothing at all.
    # The real question is whether the device does anything *besides*
    # networking, which is the sibling rule's job.
    others = {i.class_name for i in dev.interfaces
              if not i.is_network and not i.is_hub}
    if others:
        return None
    return Finding(
        id="net.network_adapter",
        title="USB network adapter",
        severity=Severity.INFO,
        detail=(
            "This is a network adapter, which is a normal thing to own. It is "
            "listed only because any new network device can change where this "
            "machine sends its traffic."
        ),
        weight=5,
        attack=["T1557"],
    )


def r_device_class_contradicts_interfaces(dev: UsbDevice) -> Finding | None:
    """The device descriptor says one thing; the interfaces say another."""
    # 0x00 means "see the interfaces", 0xef/0x02 are normal wrappers for
    # multi-function devices, 0x09 is a hub. None of those are contradictions.
    if dev.device_class in (0x00, 0x02, 0x09, 0xEF) or not dev.interfaces:
        return None
    if any(i.cls == dev.device_class for i in dev.interfaces):
        return None
    from ..core.models import USB_CLASS_NAMES
    claimed = USB_CLASS_NAMES.get(dev.device_class, f"0x{dev.device_class:02x}")
    return Finding(
        id="desc.class_contradiction",
        title=f"Says it is {claimed}, but contains {dev.class_summary}",
        severity=Severity.HIGH,
        detail=(
            f"The device-level descriptor claims class {claimed}, yet not one of "
            f"its interfaces is that class -- they are: {dev.class_summary}. "
            "Descriptors that disagree with themselves usually mean the identity "
            "was edited without the capability being changed to match."
        ),
        weight=40,
        attack=["T1200"],
    )


def r_multiple_keyboards(dev: UsbDevice) -> Finding | None:
    keyboards = [i for i in dev.interfaces if i.is_keyboard]
    if len(keyboards) < 2:
        return None
    return Finding(
        id="hid.multiple_keyboards",
        title=f"Declares {len(keyboards)} separate keyboard interfaces",
        severity=Severity.MEDIUM,
        detail=(
            f"This device presents {len(keyboards)} keyboard interfaces. One is "
            "normal; several is not, and is a known trick for splitting a "
            "payload so that no single interface looks busy."
        ),
        weight=25,
        attack=["T1200"],
    )


def r_storage_at_low_speed(dev: UsbDevice) -> Finding | None:
    """Storage running at a speed no real flash drive would accept."""
    if not dev.has_storage or not dev.speed:
        return None
    try:
        speed = float(dev.speed)
    except ValueError:
        return None
    if speed > 12:
        return None
    return Finding(
        id="desc.storage_low_speed",
        title=f"Claims to be storage but negotiated only {dev.speed} Mbps",
        severity=Severity.MEDIUM,
        detail=(
            f"This device presents a storage interface yet runs at {dev.speed} "
            "Mbps. Real flash storage would be unusably slow at that rate. "
            "HID injection tools run at this speed because it is all a keyboard "
            "needs, so storage here is likely a decoy."
        ),
        weight=25,
        attack=["T1200"],
    )


# ---------------------------------------------------------------------------
# Descriptor integrity rules
# ---------------------------------------------------------------------------

def r_interface_count_mismatch(dev: UsbDevice) -> Finding | None:
    bad = [c for c in dev.configurations if not c.interface_count_matches]
    if not bad:
        return None
    c = bad[0]
    actual = len({i.number for i in c.interfaces})
    return Finding(
        id="desc.interface_count_mismatch",
        title=f"Descriptor claims {c.num_interfaces} interfaces but provides {actual}",
        severity=Severity.MEDIUM,
        detail=(
            f"Configuration {c.value} says it has {c.num_interfaces} interfaces, "
            f"but {actual} are actually described. A device whose descriptors "
            "contradict themselves was either built carelessly or altered."
        ),
        weight=30,
        attack=["T1200"],
    )


def r_malformed_descriptors(dev: UsbDevice) -> Finding | None:
    if not dev.profile_error:
        return None
    return Finding(
        id="desc.malformed",
        title="Descriptors could not be fully parsed",
        severity=Severity.MEDIUM,
        detail=(
            f"While reading this device's descriptors: {dev.profile_error}. "
            "Malformed descriptors are worth treating with suspicion: they are "
            "also how attacks against the USB parsing code itself begin."
        ),
        weight=25,
        attack=["T1200"],
    )


def r_multiple_configurations(dev: UsbDevice) -> Finding | None:
    if len(dev.configurations) < 2:
        return None
    return Finding(
        id="desc.multiple_configurations",
        title=f"Offers {len(dev.configurations)} different configurations",
        severity=Severity.LOW,
        detail=(
            "Almost all devices offer exactly one configuration. Several means "
            "the device can present different sets of capabilities, so what it "
            "shows on inspection need not be what it uses later."
        ),
        weight=10,
    )


def r_vendor_specific_only(dev: UsbDevice) -> Finding | None:
    if not dev.interfaces or not all(i.cls == 0xFF for i in dev.interfaces):
        return None
    return Finding(
        id="desc.vendor_specific_only",
        title="Every interface is vendor-specific",
        severity=Severity.LOW,
        detail=(
            "All of this device's interfaces use class 0xFF (vendor-specific), "
            "so the descriptors reveal nothing about what it does. That is "
            "normal for some hardware, but it means this analysis cannot see "
            "inside it -- only its behaviour can."
        ),
        weight=15,
    )


# ---------------------------------------------------------------------------
# Identity rules -- spoofable, so lightly weighted on purpose
# ---------------------------------------------------------------------------

def r_gadget_vendor(dev: UsbDevice) -> Finding | None:
    name = sig.GADGET_VENDORS.get(dev.vendor_id)
    if name is None:
        return None
    return Finding(
        id="sig.usb_gadget",
        title="Identifies as a Linux USB gadget",
        severity=Severity.HIGH,
        detail=(
            f"Vendor ID {dev.vendor_id} belongs to {name}. That means this is "
            "not a simple peripheral but a complete computer emulating one. It "
            "can change what it pretends to be at any moment. Several USB attack "
            "platforms work exactly this way."
        ),
        weight=40,
        attack=["T1200"],
    )


def r_attack_tool_signature(dev: UsbDevice) -> Finding | None:
    name = sig.ATTACK_TOOL_IDS.get(dev.vid_pid)
    if name is None:
        return None
    return Finding(
        id="sig.known_attack_tool",
        title=f"Matches a known HID-injection platform: {name}",
        severity=Severity.MEDIUM,
        detail=(
            f"The ID {dev.vid_pid} matches a development board commonly used to "
            "build BadUSB devices. These IDs are trivially changed, so this is "
            "treated as a hint rather than proof -- the structural findings "
            "above carry the real weight."
        ),
        weight=35,
        attack=["T1200"],
    )


def r_junk_serial(dev: UsbDevice) -> Finding | None:
    if dev.serial is None:
        return None
    s = dev.serial.strip().lower()
    junk = s in sig.JUNK_SERIALS or len(set(s)) <= 2 or len(s) < 4
    if not junk:
        return None
    return Finding(
        id="desc.junk_serial",
        title=f"Placeholder serial number: {dev.serial!r}",
        severity=Severity.MEDIUM,
        detail=(
            "The serial number is a placeholder rather than a real identifier. "
            "It cannot be used to tell this device apart from any other, so it "
            "must not be trusted as an identity for allow-listing."
        ),
        weight=20,
    )


def r_no_serial(dev: UsbDevice) -> Finding | None:
    if dev.serial is not None:
        return None
    return Finding(
        id="desc.no_serial",
        title="No serial number",
        severity=Severity.LOW,
        detail=(
            "This device reports no serial number, so it can only be identified "
            "by which port it is in. If it is ever allow-listed, that permission "
            "would apply to anything later plugged into the same port."
        ),
        weight=8,
    )


def r_keyboard_present(dev: UsbDevice) -> Finding | None:
    """Always report a keyboard, even a plainly genuine one.

    Weight 0: this adds no risk by itself. It exists so the UI can always show
    the user "this device can type", which is the fact that matters most.
    """
    if not dev.has_keyboard:
        return None
    return Finding(
        id="hid.keyboard_present",
        title="This device can type",
        severity=Severity.INFO,
        detail=(
            "The device declares a keyboard interface, so once authorized it "
            "can send keystrokes to this machine exactly as if you typed them."
        ),
        weight=0,
        attack=["T1200"],
    )


RULES: list[Rule] = [
    r_storage_keyboard_composite,
    r_storage_branding_keyboard,
    r_keyboard_with_other_function,
    r_network_with_other_function,
    r_lone_network_adapter,
    r_device_class_contradicts_interfaces,
    r_multiple_keyboards,
    r_storage_at_low_speed,
    r_interface_count_mismatch,
    r_malformed_descriptors,
    r_multiple_configurations,
    r_vendor_specific_only,
    r_gadget_vendor,
    r_attack_tool_signature,
    r_junk_serial,
    r_no_serial,
    r_keyboard_present,
]
