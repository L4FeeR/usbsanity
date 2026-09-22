"""M2 -- profiler: turn a detected device into a fully described one.

Subscribes to `device.detected`, reads the raw descriptor blob, and fills in
`UsbDevice.configurations` and `UsbDevice.interfaces`. Publishes
`device.profiled`.

This runs while the device is still unauthorized, which is the whole point:
everything the analyzer needs is available before the kernel has bound a single
driver.
"""

from pathlib import Path

from ..core.events import Event, EventBus, Topic
from ..core.log import audit, get_logger
from ..core.models import DeviceState, UsbConfiguration, UsbDevice
from .descriptors import ParsedDescriptors, parse

log = get_logger("profiler")

DESCRIPTORS_FILE = "descriptors"
ACTIVE_CONFIG_FILE = "bConfigurationValue"


def read_descriptor_blob(syspath: str | Path) -> bytes:
    """Read the raw descriptor bytes for one device."""
    return (Path(syspath) / DESCRIPTORS_FILE).read_bytes()


def _active_configuration(
    syspath: Path, parsed: ParsedDescriptors
) -> UsbConfiguration | None:
    """Pick the configuration whose interfaces the analyzer should judge.

    An authorized device names its active configuration in sysfs. An
    unauthorized one has none -- no configuration has been set, which is
    precisely why it cannot do anything yet -- so we fall back to the first
    one, the configuration the device would get if we let it through.
    """
    if not parsed.configurations:
        return None
    try:
        raw = (syspath / ACTIVE_CONFIG_FILE).read_text().strip()
        if raw:
            value = int(raw)
            for cfg in parsed.configurations:
                if cfg.value == value:
                    return cfg
    except (OSError, ValueError):
        pass
    return parsed.configurations[0]


def profile_device(device: UsbDevice) -> UsbDevice:
    """Fill in a device's descriptor detail. Mutates and returns it."""
    syspath = Path(device.syspath)
    try:
        blob = read_descriptor_blob(syspath)
    except OSError as exc:
        # Almost always the device being unplugged mid-analysis.
        device.profile_error = f"cannot read descriptors: {exc}"
        log.warning("%s: %s", device.label, device.profile_error)
        return device

    parsed = parse(blob)
    device.configurations = parsed.configurations

    active = _active_configuration(syspath, parsed)
    if active is not None:
        device.interfaces = list(active.interfaces)

    if parsed.device is not None:
        # Prefer the descriptor's own values over the sysfs summary: this is
        # the device's raw claim, byte for byte, with nothing in between.
        device.device_class = parsed.device.device_class
        device.device_subclass = parsed.device.device_subclass
        device.device_protocol = parsed.device.device_protocol
        device.usb_version = parsed.device.usb_version
        device.bcd_device = parsed.device.bcd_device
        device.num_configurations = parsed.device.num_configurations

    if parsed.errors:
        device.profile_error = "; ".join(parsed.errors)
        log.warning("%s: malformed descriptors: %s", device.label, device.profile_error)

    device.state = DeviceState.PROFILED
    log.info("profiled %s: %d config(s), %d interface(s) -> %s",
             device.label, len(device.configurations),
             len(device.interfaces), device.class_summary)
    for iface in device.interfaces:
        log.debug("    %s", iface.describe())
    return device


class Profiler:
    """Bus-driven wrapper around `profile_device`."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus

    def register(self) -> None:
        self.bus.subscribe(Topic.DEVICE_DETECTED, self._on_detected)

    def _on_detected(self, event: Event) -> None:
        device: UsbDevice = event.payload
        profile_device(device)
        audit("device.profiled", uid=device.uid, label=device.label,
              classes=device.class_summary,
              interfaces=[i.describe() for i in device.interfaces],
              error=device.profile_error)
        self.bus.publish(Topic.DEVICE_PROFILED, device)
