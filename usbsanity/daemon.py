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
from .core.models import Assessment, Severity, UsbDevice, Verdict
from .analyzer import Analyzer
from .interceptor import Authorizer, DeviceMonitor, require_root
from .profiler import Profiler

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

        # The pipeline, assembled by subscription rather than by calling into
        # each other:  M1 detected -> M2 profiled -> M3 analyzed -> decision.
        self.profiler = Profiler(self.bus)
        self.analyzer = Analyzer(self.bus)
        self.profiler.register()
        self.analyzer.register()
        self.bus.subscribe(Topic.DEVICE_ANALYZED, self._on_analyzed)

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
    def _on_analyzed(self, event: Event) -> None:
        """Act on a finished assessment.

        This is an interim decision step. M7 (policy) will own it properly,
        with an allow-list and user preferences; for now the daemon applies the
        analyzer's proposed verdict directly, and holds anything it cannot
        clear rather than guessing.
        """
        assessment: Assessment = event.payload
        dev: UsbDevice = assessment.device

        headline = log.warning if assessment.score >= 35 else log.info
        headline("VERDICT %s  %s [%s] on %s  score %d/100",
                 assessment.verdict.value.upper(), dev.label, dev.vid_pid,
                 dev.devpath, assessment.score)
        log.info("  %s", assessment.reason)
        log.info("  interfaces: %s", dev.class_summary or "unknown")
        for f in assessment.findings:
            log.info("    [%-8s] +%-3d %s", str(f.severity).upper(), f.weight, f.title)

        if not self.config.interceptor.enforce:
            log.info("  observe-only: device left as the kernel found it")
            return

        if assessment.verdict is Verdict.ALLOW:
            self.authorizer.authorize(dev)
            return

        if assessment.verdict is Verdict.BLOCK:
            # The gate already left it unauthorized; this makes that explicit
            # in the log and the audit trail rather than relying on inaction.
            log.warning("  BLOCKED and left unauthorized")
            audit("device.blocked", uid=dev.uid, label=dev.label,
                  score=assessment.score,
                  findings=[f.id for f in assessment.findings])
            return

        # INSPECT or PROMPT: the modules that would resolve these (M4's
        # keystroke cage, M7's user prompt) do not exist yet, so the honest
        # thing is to hold the device and say so.
        log.warning("  held unauthorized: needs %s, which is not built yet "
                    "(release it with: sudo usbsanity allow %s)",
                    "behavioural analysis (M4)" if assessment.verdict is Verdict.INSPECT
                    else "a user decision (M7)", dev.devpath)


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
