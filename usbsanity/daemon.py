"""The daemon: wires the modules together and owns the process lifecycle.

Each module plugs in here by subscribing to the bus. The daemon never grows
analysis logic and, since M7, makes no decisions either: it executes what the
policy engine publishes.
"""

import atexit
import signal
import threading
import time
from pathlib import Path
from types import FrameType

from .core.config import Config
from .core.events import Event, EventBus, Topic, bus as default_bus
from .core.log import audit, get_logger
from .core.models import Decision, UsbDevice, Verdict
from .analyzer import Analyzer
from .interceptor import Authorizer, DeviceMonitor, is_authorized, require_root
from .inventory import Inventory
from .ipc import EventServer
from .notify import Notifier
from .notify.desktop import find_sessions
from .policy import PolicyEngine
from .profiler import Profiler
from .sandbox import KeystrokeCage, StorageCage, load_shortcuts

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

        # M4. Anything the analyzer marks INSPECT is handed here rather than
        # simply held, because a device that can type is only knowable by
        # what it types.
        self.cage = KeystrokeCage(self.bus, config.sandbox,
                                  authorizer=self.authorizer,
                                  enforcing=config.interceptor.enforce)

        # M6. The other half of what a dropped USB stick is for: not what the
        # device does, but what it carries.
        self.storage = StorageCage(self.bus, config.sandbox,
                                   authorizer=self.authorizer,
                                   enforcing=config.interceptor.enforce)

        # M7. The analyzer and the sandboxes only propose; the policy engine
        # weighs that against the user's rules and publishes a decision, and
        # this daemon executes it.
        self.policy = PolicyEngine(self.bus, config, is_authorized=is_authorized,
                                   guards=self.authorizer.guards)
        self.policy.register()
        self.bus.subscribe(Topic.POLICY_DECISION, self._execute)
        self.bus.subscribe(Topic.DEVICE_REMOVED, self._on_removed)

        # "Clean virus" (M6 + M8): drives whose scan found a shortcut worm,
        # by port, so the UI's button can name one. Only these can be cleaned.
        self._infected: dict[str, UsbDevice] = {}
        self._cleaning: set[str] = set()
        self._infected_lock = threading.Lock()
        self.bus.subscribe(Topic.SANDBOX_STORAGE, self._on_storage)
        self.bus.subscribe(Topic.USER_CLEAN, self._on_clean)
        self.bus.subscribe(Topic.USER_SCAN, self._on_scan)

        # The desktop alert path. It is deliberately the last subscriber and
        # entirely one-way: it reads assessments and tells the user, and no
        # decision anywhere in the pipeline waits on it.
        self.notifier = Notifier(self.bus, config.notify,
                                 enforcing=config.interceptor.enforce)

        # M8. The on-screen UI's bridge: streams every event to a connected
        # PyQt6 (or terminal) UI and feeds its allow/block clicks back in
        # as USER_COMMAND, which the policy engine above already handles. Like
        # the notifier it is advisory -- the pipeline never waits on it -- and
        # it is built here but only started once we know who to open it for.
        # What is on the bus now, for the UI's dashboard and device tab.
        self.inventory = Inventory(self.bus, is_authorized=is_authorized)
        self.inventory.register()
        self.started = time.time()

        self.ipc: EventServer | None = None
        if config.ipc.enabled:
            self.ipc = EventServer(self.bus, socket_path=config.socket_path,
                                   snapshot=self.policy.pending,
                                   devices=self.inventory.snapshot,
                                   daemon_info=self.info)

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self.config.interceptor.enforce:
            require_root()

        existing = self.monitor.scan_existing()
        log.info("bus snapshot: %d device(s) already connected", len(existing))
        for dev in existing:
            log.info("  %-8s %s  %s", dev.devpath, dev.vid_pid, dev.label)
        self.inventory.seed(existing)

        if self.config.interceptor.trust_preexisting:
            self.authorizer.trust_preexisting()

        # Release the gate on any exit path. A daemon that dies with
        # authorized_default=0 leaves the user unable to plug anything in.
        atexit.register(self.release)
        # SIGHUP matters as much as SIGINT/SIGTERM: closing the terminal the
        # daemon runs in sends it, and its default action terminates the
        # process without running atexit, which would leave the gate shut and
        # the bus dead. SIGHUP is POSIX-only, hence the getattr guard.
        signals = [signal.SIGINT, signal.SIGTERM]
        if hasattr(signal, "SIGHUP"):
            signals.append(signal.SIGHUP)
        for sig in signals:
            signal.signal(sig, self._on_signal)

        # The human whose session we are protecting: used both to open the UI
        # socket for them and to read their keyboard shortcuts.
        sessions = find_sessions(self.config.ipc.owner or self.config.notify.user)
        user_uid = sessions[0].uid if sessions else None

        # Load the host's keybindings once, as that user, so a caged payload
        # can be shown with what each chord does on this machine (GUI+Return ->
        # your terminal). Best-effort: on any device the universal built-in
        # table still annotates the common shortcuts.
        try:
            self.cage.shortcuts = load_shortcuts(uid=user_uid)
        except Exception:
            log.debug("could not load host keybindings; using the builtin table")

        self.notifier.register()
        if self.ipc is not None:
            # Open the socket for the same human the notifier alerts.
            self.ipc.set_owner(user_uid)
            self.ipc.start()
        self.authorizer.engage()
        self.monitor.start()
        mode = "ENFORCING" if self.config.interceptor.enforce else "OBSERVE-ONLY"
        log.info("USBSanity running in %s mode -- plug in a device to test", mode)
        audit("daemon.started", mode=mode)

    def info(self) -> dict:
        """How the daemon is running, for the UI's status line."""
        from . import __version__
        return {"version": __version__,
                "mode": "enforce" if self.config.interceptor.enforce else "observe",
                "started": self.started,
                "buses": list(self.config.interceptor.buses) or ["all"],
                "pending": len(self.policy.pending())}

    def run(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                self._stop.wait(1.0)
                # Picks up `usbsanity allow/block --remember` from the CLI.
                self.policy.tick()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self.monitor.stop()
        if self.ipc is not None:
            self.ipc.stop()
        self.notifier.stop()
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

    # -- executing decisions -----------------------------------------------
    def _on_removed(self, event: Event) -> None:
        # Trust from startup belongs to the device that was in the port, not
        # the port. Once it leaves, whatever is plugged in next is a stranger.
        self.authorizer.forget(event.payload.syspath)
        with self._infected_lock:
            self._infected.pop(event.payload.devpath, None)

    def _scan_when_mounted(self, dev: UsbDevice, d: Decision) -> None:
        """A drive that reaches the session unscanned -- observe-only mode, or
        let through without `inspect_storage` -- has its files read once the
        desktop mounts it. Keyboards are the cage's business, not this."""
        cfg = self.config.sandbox
        if not (cfg.enabled and cfg.scan_mounted and dev.has_storage
                and not dev.has_keyboard):
            return
        if d.verdict not in (Verdict.ALLOW, Verdict.INSPECT):
            return
        if d.enforced and d.verdict is Verdict.INSPECT:
            return                     # the sandboxed scan is already on it
        log.info("  will read its files as soon as it is mounted (open it, or "
                 "press Scan drive in the window)")
        self.storage.watch_mounted_async(dev)

    # -- cleaning a drive ------------------------------------------------------
    def _on_storage(self, event: Event) -> None:
        report = event.payload
        dev = report.device
        with self._infected_lock:
            self._cleaning.discard(dev.devpath)
            if getattr(report, "cleanable", False):
                self._infected[dev.devpath] = dev
            else:
                self._infected.pop(dev.devpath, None)

    def _on_scan(self, event: Event) -> None:
        """The UI asked to read a drive's files now.

        Through the desktop's mount if there is one; otherwise our own
        read-only mount in a throwaway namespace -- the `inspect_storage`
        scan, run because the person explicitly asked for it. Drives only:
        a keyboard is the cage's business.
        """
        cmd = event.payload or {}
        devpath = cmd.get("devpath", "")
        dev = self.inventory.device(devpath)
        if dev is None or not dev.has_storage or dev.has_keyboard:
            log.warning("scan %s refused: no storage device on that port", devpath)
            return
        log.info("UI (uid=%s) asked to scan %s now", cmd.get("uid"), dev.label)
        from .sandbox.storage import mounted_partitions
        mounts = mounted_partitions(dev)
        if mounts:
            def run() -> None:
                self.bus.publish(Topic.SANDBOX_STORAGE,
                                 self.storage.scan_mounted(dev, mounts))
            threading.Thread(target=run, daemon=True,
                             name=f"usbsanity-scan-{devpath}").start()
        else:
            self.storage.inspect_async(dev)

    def _on_clean(self, event: Event) -> None:
        """The UI asked to remove a shortcut worm from a drive.

        Refused unless the drive's last scan found one: the button is an
        answer to a specific finding, not a way to get any device mounted
        read-write. Refused too in observe-only mode, where the daemon never
        touches a device.
        """
        cmd = event.payload or {}
        devpath = cmd.get("devpath", "")
        with self._infected_lock:
            dev = self._infected.get(devpath)
            if dev is None:
                log.warning("clean %s refused: no infected drive on that port", devpath)
                return
        # In observe-only mode the daemon never mounts or authorizes anything
        # itself -- but a drive the desktop has mounted can be cleaned right
        # there, and the person asked for it.
        from .sandbox.storage import mounted_partitions
        if not self.config.interceptor.enforce and not mounted_partitions(dev):
            log.warning("clean %s refused: observe-only mode only cleans a drive "
                        "the desktop has mounted", devpath)
            return
        with self._infected_lock:
            if devpath in self._cleaning:
                log.info("clean %s already running", devpath)
                return
            self._cleaning.add(devpath)
        from .sandbox.disinfect import default_quarantine_dir
        self.storage.clean_async(dev, default_quarantine_dir(),
                                 requested_by=cmd.get("uid"))

    def _execute(self, event: Event) -> None:
        """Carry out one policy decision. No judgement happens here: M7 has
        already weighed the evidence against the rules."""
        d: Decision = event.payload
        dev: UsbDevice = d.device

        if not d.enforced:
            if d.stage == "arrival":
                why = ("observe-only" if not self.config.interceptor.enforce
                       else f"usb{dev.busnum} is not a guarded bus "
                            f"(interceptor.buses)")
                log.info("  %s: device left as the kernel found it", why)
                self._scan_when_mounted(dev, d)
            return

        if d.verdict is Verdict.ALLOW:
            if d.stage in ("cage", "storage"):
                log.info("  %s cleared %s -- releasing it to the system",
                         d.stage, dev.label)
            elif d.source == "rule":
                log.info("  %s", d.reason)
            self.authorizer.authorize(dev)
            if d.stage == "arrival":
                self._scan_when_mounted(dev, d)
            return

        if d.verdict is Verdict.BLOCK:
            if d.stage == "arrival":
                # The gate already left it unauthorized; this makes that
                # explicit in the log and audit trail rather than relying on
                # inaction.
                log.warning("  BLOCKED and left unauthorized: %s", d.reason)
                assessment = d.basis
                audit("device.blocked", uid=dev.uid, label=dev.label,
                      source=d.source,
                      score=getattr(assessment, "score", None),
                      findings=[f.id for f in getattr(assessment, "findings", [])])
                # Optionally find out what it would have done. The verdict is
                # settled and nothing the device does in the cage reopens it.
                if d.record_payload:
                    log.warning("  caging it anyway to record the payload")
                    self.cage.inspect_async(dev, blocked_on_arrival=True)
            else:
                self.authorizer.deauthorize(dev)
            return

        if d.verdict is Verdict.INSPECT:
            if d.sandbox == "storage":
                log.info("  %s", d.reason)
                self.storage.inspect_async(dev)
            else:
                # M4 authorizes the device itself so that it can type -- into
                # a grabbed evdev node that goes nowhere.
                self.cage.inspect_async(dev)
            return

        # PROMPT: held for a person.
        log.warning("  %s held unauthorized: %s", dev.label, d.reason)
        log.warning("  decide with: sudo usbsanity allow %s [--remember]  |  "
                    "sudo usbsanity block %s [--remember]", dev.devpath, dev.devpath)
        if d.stage != "arrival":
            # A sandbox authorized it to look; holding means taking that back.
            self.authorizer.deauthorize(dev)


def build_daemon(config_path: Path | None = None) -> Daemon:
    from .core.log import setup_audited

    config = Config.load(config_path)
    setup_audited(config.log_level)
    return Daemon(config)
