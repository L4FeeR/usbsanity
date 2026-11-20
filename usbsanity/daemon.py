"""The daemon: wires the modules together and owns the process lifecycle.

Each module plugs in here by subscribing to the bus. The daemon never grows
analysis logic and, since M7, makes no decisions either: it executes what the
policy engine publishes.
"""

import atexit
import signal
import threading
from pathlib import Path
from types import FrameType

from .core.config import Config
from .core.events import Event, EventBus, Topic, bus as default_bus
from .core.log import audit, get_logger
from .core.models import Decision, UsbDevice, Verdict
from .analyzer import Analyzer
from .interceptor import Authorizer, DeviceMonitor, is_authorized, require_root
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

        # The desktop alert path. It is deliberately the last subscriber and
        # entirely one-way: it reads assessments and tells the user, and no
        # decision anywhere in the pipeline waits on it.
        self.notifier = Notifier(self.bus, config.notify,
                                 enforcing=config.interceptor.enforce)

        # M8. The on-screen UI's bridge: streams every event to a connected
        # Quickshell (or terminal) UI and feeds its allow/block clicks back in
        # as USER_COMMAND, which the policy engine above already handles. Like
        # the notifier it is advisory -- the pipeline never waits on it -- and
        # it is built here but only started once we know who to open it for.
        self.ipc: EventServer | None = None
        if config.ipc.enabled:
            self.ipc = EventServer(self.bus, socket_path=config.socket_path,
                                   snapshot=self.policy.pending)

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
            return

        if d.verdict is Verdict.ALLOW:
            if d.stage in ("cage", "storage"):
                log.info("  %s cleared %s -- releasing it to the system",
                         d.stage, dev.label)
            elif d.source == "rule":
                log.info("  %s", d.reason)
            self.authorizer.authorize(dev)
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
