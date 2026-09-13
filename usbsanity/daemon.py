"""The daemon: wires the modules together and owns the process lifecycle.

Right now it hosts M0 (core) and M1 (interceptor). Each further module plugs
in here by subscribing to the bus -- the daemon itself never grows analysis
logic, it only decides what is running.
"""

import atexit
import signal
import threading
from pathlib import Path
from types import FrameType

from .core.config import Config, LOG_DIR
from .core.events import Event, EventBus, Topic, bus as default_bus
from .core.log import audit, get_logger
from .core.models import UsbDevice
from .interceptor import Authorizer, DeviceMonitor, require_root

log = get_logger("daemon")


class Daemon:
    def __init__(self, config: Config, bus: EventBus | None = None) -> None:
        self.config = config
        self.bus = bus or default_bus
        self.authorizer = Authorizer(
            enforce=config.interceptor.enforce,
            buses=config.interceptor.buses,
        )
        self.monitor = DeviceMonitor(self.bus)
        self._stop = threading.Event()
        self._released = False

        self.bus.subscribe(Topic.DEVICE_DETECTED, self._on_detected)

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self.config.interceptor.enforce:
            require_root()

        existing = self.monitor.scan_existing()
        log.info("bus snapshot: %d device(s) already connected", len(existing))
        for dev in existing:
            log.info("  %-8s %s  %s", dev.devpath, dev.vid_pid, dev.label)

        if self.config.interceptor.trust_preexisting:
            self.authorizer.trust_preexisting()

        # Release the gate on any exit path. A daemon that dies with
        # authorized_default=0 leaves the user unable to plug anything in.
        atexit.register(self.release)
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, self._on_signal)

        self.authorizer.engage()
        self.monitor.start()
        mode = "ENFORCING" if self.config.interceptor.enforce else "OBSERVE-ONLY"
        log.info("USBSanity running in %s mode -- plug in a device to test", mode)
        audit("daemon.started", mode=mode)

    def run(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                self._stop.wait(1.0)
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self.monitor.stop()
        self.release()
        audit("daemon.stopped")
        log.info("shutdown complete")

    def release(self) -> None:
        """Idempotent -- reachable from atexit, a signal, and shutdown()."""
        if self._released:
            return
        self._released = True
        self.authorizer.release()

    def _on_signal(self, signum: int, frame: FrameType | None) -> None:
        log.info("caught %s, shutting down", signal.Signals(signum).name)
        self._stop.set()

    # -- pipeline ----------------------------------------------------------
    def _on_detected(self, event: Event) -> None:
        """Handle a newly detected device.

        M2-M7 will take over this decision. Until they exist, the daemon does
        the safe, honest thing: report what arrived, and (in enforce mode)
        leave it sitting unauthorized rather than pretend to have analysed it.
        """
        dev: UsbDevice = event.payload
        log.warning("NEW DEVICE  %s  [%s]  on %s", dev.label, dev.vid_pid, dev.devpath)
        log.info("  class=%#04x sub=%#04x proto=%#04x  usb=%s  speed=%sMbps  serial=%s",
                 dev.device_class, dev.device_subclass, dev.device_protocol,
                 dev.usb_version, dev.speed, dev.serial or "<none>")
        if not self.config.interceptor.enforce:
            log.info("  observe-only: device left as the kernel found it")
            return
        log.warning("  held unauthorized pending analysis "
                    "(no analyzer wired in yet -- run `usbsanity allow %s` to release)",
                    dev.devpath)


def build_daemon(config_path: Path | None = None) -> Daemon:
    from .core import log as logmod

    config = Config.load(config_path)
    json_log = LOG_DIR / "events.jsonl"
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        json_log = None  # not root; console logging only
    logmod.setup(config.log_level, json_log)
    return Daemon(config)
