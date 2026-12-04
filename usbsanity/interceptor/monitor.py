"""udev-based device monitor -- the entry point of the whole pipeline.

Listens on the kernel's netlink uevent socket (via pyudev) for USB devices
appearing and disappearing, builds a minimal `UsbDevice` identity for each,
and publishes it. It deliberately does *not* analyse anything: its only job is
to notice, identify and hand off, so that the time between "device plugged in"
and "device is known about" stays as close to zero as possible.

Note the ordering guarantee we rely on: the kernel emits the `add` uevent for
a `usb_device` after it has read the device's descriptors but, when
`authorized_default` is 0, before any driver is bound. So by the time this
module sees a device, we can read everything it claims about itself while it
is still completely inert.
"""

import os
import threading
from collections.abc import Callable
from pathlib import Path

from ..core.events import EventBus, Topic
from ..core.log import audit, get_logger
from ..core.models import DeviceState, UsbDevice

log = get_logger("interceptor.monitor")

try:
    import pyudev
except ImportError:  # pragma: no cover - environment dependent
    pyudev = None  # type: ignore[assignment]


def _attr(syspath: Path, name: str, default: str = "") -> str:
    """Read one sysfs attribute, tolerating the device vanishing mid-read."""
    try:
        return (syspath / name).read_text().strip()
    except (OSError, UnicodeDecodeError):
        return default


def _attr_int(syspath: Path, name: str, default: int = 0) -> int:
    raw = _attr(syspath, name)
    try:
        return int(raw, 10)
    except ValueError:
        return default


def basic_device(syspath: str | Path) -> UsbDevice | None:
    """Build the identity half of a `UsbDevice` straight from sysfs.

    Only the fields the kernel exposes as plain attributes. Interfaces and the
    rest of the descriptor detail are M2's job -- and have to be, because a
    deauthorized device has no interface nodes in sysfs at all.
    """
    path = Path(syspath)
    vid = _attr(path, "idVendor")
    pid = _attr(path, "idProduct")
    if not vid or not pid:
        return None  # not a usb_device, or already unplugged

    return UsbDevice(
        syspath=str(path),
        devpath=path.name,
        busnum=_attr_int(path, "busnum"),
        devnum=_attr_int(path, "devnum"),
        vendor_id=vid.lower(),
        product_id=pid.lower(),
        vendor_name=_attr(path, "manufacturer"),
        product_name=_attr(path, "product"),
        serial=_attr(path, "serial") or None,
        device_class=int(_attr(path, "bDeviceClass", "0") or "0", 16),
        device_subclass=int(_attr(path, "bDeviceSubClass", "0") or "0", 16),
        device_protocol=int(_attr(path, "bDeviceProtocol", "0") or "0", 16),
        bcd_device=_attr(path, "bcdDevice"),
        usb_version=_attr(path, "version"),
        speed=_attr(path, "speed"),
        max_power_ma=int(_attr(path, "bMaxPower", "0mA").removesuffix("mA") or 0),
        num_configurations=_attr_int(path, "bNumConfigurations", 1),
        authorized=_attr(path, "authorized", "1") == "1",
        removable=_attr(path, "removable"),
    )


class DeviceMonitor:
    """Watches the USB bus and publishes detection/removal events."""

    def __init__(self, bus: EventBus, *, on_detect: Callable[[UsbDevice], None] | None = None):
        self.bus = bus
        self.on_detect = on_detect
        self._observer = None
        self._running = threading.Event()
        # Devices we have seen, keyed by syspath, so a `remove` can report
        # which device left even though its sysfs entry is already gone.
        self._known: dict[str, UsbDevice] = {}

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if pyudev is None:
            raise RuntimeError(
                "pyudev is not installed. Install it with:\n"
                "    sudo pacman -S python-pyudev"
            )
        context = pyudev.Context()
        monitor = pyudev.Monitor.from_netlink(context)
        monitor.filter_by(subsystem="usb", device_type="usb_device")
        self._observer = pyudev.MonitorObserver(
            monitor, callback=self._on_uevent, name="usbsanity-udev"
        )
        self._observer.start()
        self._running.set()
        log.info("monitoring USB bus for device events")

    def stop(self) -> None:
        self._running.clear()
        if self._observer is not None:
            self._observer.stop()
            self._observer = None
        log.info("monitor stopped")

    def join(self) -> None:
        """Block the calling thread while the monitor runs."""
        while self._running.is_set():
            self._running.wait(1.0)

    # -- events ------------------------------------------------------------
    def _on_uevent(self, device) -> None:  # pyudev.Device
        # This runs as the top frame of pyudev's observer thread. An exception
        # escaping here kills that thread, and detection then stops while the
        # daemon still looks alive -- the worst failure this module has, since
        # it fails open and silent. So nothing is allowed to propagate: one bad
        # event is logged and the monitor keeps running.
        try:
            action = device.action
            syspath = device.sys_path
            if action == "add":
                self._handle_add(syspath)
            elif action == "remove":
                self._handle_remove(syspath)
        except Exception:
            log.exception("error handling uevent; monitor continues")

    def _handle_add(self, syspath: str) -> None:
        dev = basic_device(syspath)
        if dev is None:
            log.debug("ignoring add for %s (no descriptors, likely a hub or race)", syspath)
            return
        if dev.is_hub:
            log.info("hub connected: %s -- not gated", dev.label)
            return

        self._known[syspath] = dev
        dev.state = DeviceState.DETECTED
        log.info("detected %s [%s] on %s (authorized=%s)",
                 dev.label, dev.vid_pid, dev.devpath, dev.authorized)
        audit("device.detected", uid=dev.uid, label=dev.label,
              vid_pid=dev.vid_pid, devpath=dev.devpath,
              authorized=dev.authorized)

        self.bus.publish(Topic.DEVICE_DETECTED, dev)
        if self.on_detect is not None:
            self.on_detect(dev)

    def _handle_remove(self, syspath: str) -> None:
        dev = self._known.pop(syspath, None)
        if dev is None:
            return
        dev.state = DeviceState.REMOVED
        log.info("removed %s [%s]", dev.label, dev.vid_pid)
        audit("device.removed", uid=dev.uid, label=dev.label)
        self.bus.publish(Topic.DEVICE_REMOVED, dev)

    # -- startup scan ------------------------------------------------------
    def scan_existing(self) -> list[UsbDevice]:
        """Enumerate what is already plugged in, without publishing detections.

        Used at startup to populate the trust list and to give the UI an
        initial picture of the bus.
        """
        from .authorization import connected_devices

        found: list[UsbDevice] = []
        for path in connected_devices():
            dev = basic_device(path)
            if dev is None or dev.is_hub:
                continue
            dev.preexisting = True
            # udev reports the resolved /sys/devices/... path, not the
            # /sys/bus/usb/devices symlink; key by that or removals never match.
            self._known[os.path.realpath(path)] = dev
            found.append(dev)
        return found
