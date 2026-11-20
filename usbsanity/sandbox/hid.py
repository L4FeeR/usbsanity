"""M4 -- the keystroke cage.

The problem this solves: descriptors only say what a device *may* do. A
Rubber Ducky's descriptors are indistinguishable from a cheap keyboard's,
because it is a keyboard -- that is the attack. The only thing that separates
it from the keyboard on your desk is what it does in the first few seconds
after it is plugged in. So we have to let it act, and make its actions land
nowhere.

How the cage works:

  1. The device arrives unauthorized, so no driver is bound and it cannot
     type. But that also means it has no input node, so we cannot watch it.
  2. We authorize it. `usbhid` binds and `/dev/input/eventN` appears.
  3. We open that node and call `EVIOCGRAB` on it. A grabbed evdev node
     delivers its events to exactly one reader -- us. X11, Wayland and the
     VT console all stop seeing the device. It can type as fast as it likes
     into a buffer that goes nowhere.
  4. We watch, live. The moment the stream condemns itself we stop and
     deauthorize, rather than waiting out the window.

The honest caveat, stated here because it is the thing a reader should
check: steps 2 and 3 are not atomic. Between the driver binding and our grab
there is a window, measured below in `_open_nodes` and typically under two
milliseconds, in which a keystroke would reach the session. Injectors do not
usually type into it -- they have to wait for the host to finish enumerating
and load the driver before their keystrokes go anywhere at all, which is why
Ducky Script begins with a DELAY of 500-3000 ms. It is a real window, not a
theoretical one, and closing it properly needs per-interface authorization
(`<iface>/authorized`), which is M4's obvious next refinement.
"""

import json
import os
import selectors
import threading
import time
from pathlib import Path

from ..core.config import LOG_DIR, SandboxConfig
from ..core.events import EventBus, Topic
from ..core.log import audit, finding_records, get_logger
from ..core.models import (
    DeviceState, Finding, HidReport, Keystroke, Severity, UsbDevice, Verdict,
)
from . import hostkeys
from .decoder import (
    TIMING_FINDING_IDS, decode, intent_findings, stream_timing,
    timing_findings, transcribe_streams,
)
from .deobfuscate import unwrap
from .intel import extract_iocs, infer_target
from .keymap import MODIFIERS, key_name

log = get_logger("sandbox.hid")

try:
    import evdev
    from evdev import ecodes
except ImportError:  # pragma: no cover - environment dependent
    evdev = None  # type: ignore[assignment]
    ecodes = None  # type: ignore[assignment]

# How often to look for the input node once the driver has been let in. Tight,
# because every millisecond here is a millisecond of the race window above.
NODE_POLL_INTERVAL = 0.001
# Re-check the live verdict every this many new keystrokes, so a 2000 wpm
# burst does not run the whole pattern set once per key. Counted in
# keystrokes rather than seconds on purpose: the kernel can hand us a batch
# of events in a single read, and a wall-clock gate would let that entire
# batch through before looking at any of it.
LIVE_CHECK_EVERY = 4
# How often the capture loop looks for input nodes that bound late.
NODE_RESCAN_INTERVAL = 0.1
# Severity at which a live detection stops the capture instead of noting it.
ABORT_AT = Severity.CRITICAL


def assess(report: HidReport, wpm_threshold: float,
           shortcuts: dict | None = None) -> HidReport:
    """Fill in a report's transcript, statistics, findings and verdict.

    Split out of the cage so the judgement can be run over any keystroke
    stream -- a replayed payload, an incident reconstructed from the audit
    log -- and not only over one captured live from an evdev node.

    `shortcuts` is the host's chord->meaning table (see `hostkeys`); it only
    annotates which shortcuts the payload triggered and never affects the
    score or verdict. Omitted, the universal built-in table is used, so a
    capture is annotated on any device.
    """
    report.shortcuts = hostkeys.match(
        report.keystrokes, shortcuts or hostkeys.builtin_shortcuts())

    timing = stream_timing(report.keystrokes)
    report.transcript = transcribe_streams(report.keystrokes)
    report.wpm = timing.wpm
    report.interval_cv = timing.interval_cv
    report.duration = report.duration or timing.duration

    # M5. Peel the obfuscation first, then judge what was underneath: a
    # payload that reads `-enc aQBlAHgA...` is only "suspicious encoding"
    # until you decode it, at which point it is a remote-code-execution
    # attempt and the findings should say so.
    report.layers = unwrap(report.transcript)
    decoded = [layer.decoded for layer in report.layers]
    report.iocs = extract_iocs(report.transcript, *decoded)
    report.target = infer_target(report.transcript, *decoded)

    findings = timing_findings(timing, wpm_threshold)
    findings += intent_findings(report.transcript)
    seen = {f.id for f in findings}

    concealed: list[Finding] = []
    for layer in report.layers:
        for finding in intent_findings(layer.decoded):
            if finding.id in seen:
                continue        # already visible in the plain text
            seen.add(finding.id)
            finding.detail = (f"Concealed inside a {layer.method} layer. "
                              + finding.detail)
            concealed.append(finding)

    if concealed:
        # Obfuscation plus what it hid is worse than either alone: the
        # encoding exists specifically so this would not be read.
        findings.append(Finding(
            id="hid.concealed_payload",
            title=f"Hid {len(concealed)} hostile behaviour(s) behind encoding",
            severity=Severity.CRITICAL,
            detail=("Decoding the payload revealed behaviour that was not "
                    "visible in the typed text: "
                    + ", ".join(f.title.lower() for f in concealed)
                    + f". Innermost layer: {report.layers[-1].decoded[:160]!r}"),
            weight=35,
            attack=["T1027", "T1140"],
        ))
        findings += concealed

    report.findings = findings
    report.findings.sort(key=lambda f: (f.severity, f.weight), reverse=True)

    # Rhythm and content answer different questions, so they carry different
    # authority. Rhythm identifies the typist: nothing with fingers types at
    # 2000 wpm or with a constant delay between keys, so a timing finding is
    # proof the device typed this itself, and that is enough to cut it off.
    # Content only describes the text. A person may legitimately type
    # something that looks exactly like a payload -- `curl ... | bash` is a
    # real thing real people run -- and blocking the keyboard they are
    # holding, on that evidence alone, is a false positive that teaches them
    # to turn the tool off. That case is what PROMPT is for.
    mechanical = [f for f in report.findings if f.id in TIMING_FINDING_IDS]
    content = [f for f in report.findings if f.id not in TIMING_FINDING_IDS]

    if report.blocked_on_arrival:
        # The descriptors already condemned this device; the cage was opened
        # only to record the payload. Nothing it does in here can earn it a
        # pass, including saying nothing at all -- an injector that waits out
        # the window must not be rewarded for patience.
        report.verdict = Verdict.BLOCK
        report.reason = (
            f"blocked on its descriptors before the cage opened; "
            + (f"it then typed {len(report.keystrokes)} keystroke(s), recorded below"
               if report.keystrokes else
               "it typed nothing in the window, which changes nothing")
        )
    elif not report.keystrokes:
        report.verdict = Verdict.ALLOW
        report.reason = (f"held for {report.duration:.1f}s and typed nothing; "
                         f"behaves like the keyboard it claims to be")
    elif mechanical:
        report.verdict = Verdict.BLOCK
        report.reason = (f"typed {len(report.keystrokes)} keystroke(s) no human "
                         f"could have: {mechanical[0].title.lower()}"
                         + (f", carrying {len(content)} hostile indicator(s)"
                            if content else ""))
    elif content:
        report.verdict = Verdict.PROMPT
        report.reason = (f"typed {len(content)} hostile-looking command(s), but "
                         f"at a human rhythm ({report.wpm:.0f} wpm, {report.interval_cv:.0%} "
                         f"variation) -- this may be the person at the keyboard, "
                         f"so it is held for you to decide")
    else:
        report.verdict = Verdict.ALLOW
        report.reason = (f"typed {len(report.keystrokes)} keystroke(s) at a human "
                         f"rate with nothing hostile in them")
    return report


def save_capture(report: HidReport, directory: Path = LOG_DIR / "captures") -> Path | None:
    """Keep the full capture -- every key, its node and its timestamp.

    The alert shows a summary; this is the evidence, and what the timing
    thresholds get tuned against when a real device behaves unexpectedly.
    """
    if not report.keystrokes:
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = directory / f"{stamp}-{report.device.devpath}.json"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report.to_dict(), indent=1, default=str))
    except OSError as exc:
        log.debug("could not save capture: %s", exc)
        return None
    log.info("  full capture saved to %s", path)
    return path


def event_nodes(device: UsbDevice) -> list[Path]:
    """Every `/dev/input/event*` this USB device owns, via sysfs.

    Read out of sysfs rather than by matching on device names, because a
    hostile device chooses its own name and two of them can collide. The
    sysfs tree is the kernel's own parentage record and cannot be spoofed.
    """
    root = Path(device.syspath)
    if not root.is_dir():
        return []
    found: list[Path] = []
    # <usb device>/<interface>/<hid driver>/input/inputN/eventM
    for iface in sorted(root.glob(f"{device.devpath}:*")):
        for entry in sorted(iface.rglob("event*")):
            # `wakeup/wakeupN/event_count` also matches "event*".
            if not entry.is_dir() or not entry.parent.name.startswith("input"):
                continue
            node = Path("/dev/input") / entry.name
            if node.exists() and node not in found:
                found.append(node)
    return found


class KeystrokeCage:
    """Holds one device, lets it type, and keeps what it types contained."""

    def __init__(self, bus: EventBus, config: SandboxConfig,
                 authorizer=None, enforcing: bool = False,
                 shortcuts: dict | None = None) -> None:
        self.bus = bus
        self.config = config
        self.authorizer = authorizer
        self.enforcing = enforcing
        # The host's chord->meaning table, so a captured payload can be shown
        # with what each shortcut does on this machine. The daemon loads it
        # once (as the session user) and sets it; None falls back to the
        # universal built-in table, which works on any device.
        self.shortcuts = shortcuts
        self._active: set[str] = set()
        self._lock = threading.Lock()

    # -- entry points ------------------------------------------------------
    def inspect_async(self, device: UsbDevice,
                      blocked_on_arrival: bool = False) -> bool:
        """Cage a device on its own thread.

        The bus dispatches synchronously, and a capture takes seconds. The
        caller is the thread deciding what to do with the device; it cannot
        sit here waiting.
        """
        with self._lock:
            if device.syspath in self._active:
                log.debug("%s is already in the cage", device.label)
                return False
            self._active.add(device.syspath)

        threading.Thread(
            target=self._run, args=(device, blocked_on_arrival), daemon=True,
            name=f"usbsanity-cage-{device.devpath}",
        ).start()
        return True

    def _run(self, device: UsbDevice, blocked_on_arrival: bool = False) -> None:
        try:
            report = self.inspect(device, blocked_on_arrival)
        except Exception:
            log.exception("cage failed on %s -- failing closed", device.label)
            self._fail_closed(device)
            return
        finally:
            with self._lock:
                self._active.discard(device.syspath)
        path = save_capture(report)
        if path is not None:
            audit("sandbox.capture", uid=device.uid, label=device.label,
                  path=str(path))
        self.bus.publish(Topic.SANDBOX_REPORT, report)

    def inspect(self, device: UsbDevice,
                blocked_on_arrival: bool = False) -> HidReport:
        """Run one device through the cage. Blocks for up to the full window.

        `blocked_on_arrival` means the device was already condemned by M3 and
        is being caged purely to record its payload. It changes nothing about
        containment -- the keystrokes go nowhere either way -- only about the
        verdict, which is fixed at BLOCK before the cage even opens.
        """
        if evdev is None:
            raise RuntimeError(
                "python-evdev is not installed. Install it with:\n"
                "    sudo pacman -S python-evdev"
            )

        report = HidReport(device=device, blocked_on_arrival=blocked_on_arrival)
        device.state = DeviceState.SANDBOXED
        log.warning("CAGE  %s [%s] on %s -- letting it type into a dead end%s",
                    device.label, device.vid_pid, device.devpath,
                    " (already blocked; recording the payload only)"
                    if blocked_on_arrival else "")
        audit("sandbox.started", uid=device.uid, label=device.label,
              devpath=device.devpath)
        self.bus.publish(Topic.SANDBOX_STARTED, device)

        opened: list = []
        try:
            opened = self._open_nodes(device, report)
            if not opened:
                return self._finish_no_input(device, report)
            self._capture(device, report, opened)
            # Decided, and cut off if condemned, *before* the grab is let go.
            # The other order leaves a device that is still typing authorized
            # and ungrabbed for as long as the verdict takes -- every key in
            # that gap lands on the desktop.
            self._conclude(device, report)
        except BaseException:
            if opened:
                self._fail_closed(device)
            raise
        finally:
            self._release_nodes(opened)
        return report

    # -- setting up --------------------------------------------------------
    def _open_nodes(self, device: UsbDevice, report: HidReport) -> list:
        """Authorize, wait for the input nodes, open and grab them.

        Returns the opened `InputDevice`s. The gap between authorizing and
        grabbing is measured and logged: it is the cage's one real weakness
        and it should be visible in the record, not buried in a comment.
        """
        already_bound = bool(event_nodes(device))

        if already_bound:
            # Observe-only, or a device the kernel bound before we got to it.
            # Either way it is already live on the session, and grabbing it
            # would yank a possibly-legitimate keyboard out from under the
            # user mid-sentence.
            if not self.enforcing and not self.config.observe_capture:
                log.info("  observe-only: %s is already bound to the session; "
                         "not capturing (set sandbox.observe_capture to "
                         "override)", device.label)
                return []
            log.warning("  %s was already bound -- anything it typed before "
                        "now already reached the session", device.label)
        else:
            t0 = time.monotonic()
            if self.authorizer is not None and not self.authorizer.authorize(device):
                log.error("  could not authorize %s for inspection", device.label)
                return []
            nodes = self._wait_for_nodes(device)
            gap_ms = (time.monotonic() - t0) * 1000.0
            if not nodes:
                log.info("  %s exposed no input node in %.1fs -- it does not "
                         "actually type", device.label, self.config.node_wait_seconds)
                return []
            log.info("  input node(s) %s appeared after %.1f ms",
                     ", ".join(n.name for n in nodes), gap_ms)
            audit("sandbox.race_window_ms", uid=device.uid, ms=round(gap_ms, 2))

        opened = []
        grabbed = []
        for node in event_nodes(device):
            handle, ok = self._grab(node)
            if handle is not None:
                opened.append(handle)
                grabbed.append(ok)
        # Contained only if every node is: one ungrabbed keyboard is enough.
        report.contained = bool(grabbed) and all(grabbed)

        if opened:
            log.warning("  grabbed %d node(s); %s is now typing into nothing",
                        len(opened), device.label)
        return opened

    def _grab(self, node: Path):
        """Open and grab one node. Returns (handle, grabbed)."""
        try:
            handle = evdev.InputDevice(str(node))
        except OSError as exc:
            log.warning("  cannot open %s: %s", node, exc)
            return None, False
        # The grab is the containment. Without it we are a keylogger
        # watching an attack succeed.
        if not (self.enforcing or self.config.observe_capture):
            return handle, False
        try:
            handle.grab()
        except OSError as exc:
            log.error("  GRAB FAILED on %s (%s) -- keystrokes from "
                      "this device are reaching the session", node, exc)
            return handle, False
        return handle, True

    def _grab_late_nodes(self, device: UsbDevice, report: HidReport,
                         opened: list, selector) -> None:
        """A device's interfaces do not all bind at once. An input node that
        appears after the cage closed would type straight onto the desktop."""
        known = {Path(getattr(h, "path", "")).name for h in opened}
        for node in event_nodes(device):
            if node.name in known:
                continue
            handle, ok = self._grab(node)
            if handle is None:
                continue
            if not ok:
                report.contained = False
            opened.append(handle)
            selector.register(handle, selectors.EVENT_READ)
            log.warning("  late input node %s grabbed", node.name)

    def _wait_for_nodes(self, device: UsbDevice) -> list[Path]:
        deadline = time.monotonic() + self.config.node_wait_seconds
        while time.monotonic() < deadline:
            nodes = event_nodes(device)
            if nodes:
                return nodes
            time.sleep(NODE_POLL_INTERVAL)
        return []

    def _release_nodes(self, opened: list) -> None:
        """Always runs. A grab we fail to release is a dead keyboard."""
        for handle in opened:
            try:
                handle.ungrab()
            except OSError:
                pass        # never grabbed, or already gone
            try:
                handle.close()
            except OSError:
                pass

    # -- the capture loop --------------------------------------------------
    def _capture(self, device: UsbDevice, report: HidReport, opened: list) -> None:
        selector = selectors.DefaultSelector()
        for handle in opened:
            selector.register(handle, selectors.EVENT_READ)

        started = time.monotonic()
        deadline = started + self.config.hid_capture_seconds
        last_key = started
        checked_at = 0
        # Modifiers are per node: SHIFT held on one keyboard does not
        # capitalise what another one types.
        held: dict[str, set[str]] = {}
        origin: float | None = None
        aborted = False

        rescan_at = started
        try:
            while not aborted:
                now = time.monotonic()
                if now >= rescan_at:
                    rescan_at = now + NODE_RESCAN_INTERVAL
                    self._grab_late_nodes(device, report, opened, selector)
                if now >= deadline:
                    log.info("  capture window closed after %.1fs",
                             self.config.hid_capture_seconds)
                    break
                # A device that has said nothing for the idle timeout has
                # said all it is going to. Ends the hostage situation early
                # for a keyboard that is simply a keyboard.
                if report.keystrokes and now - last_key > self.config.hid_idle_timeout:
                    log.info("  quiet for %.1fs -- ending capture",
                             self.config.hid_idle_timeout)
                    break
                if not report.keystrokes and now - started > self.config.hid_idle_timeout * 2:
                    log.info("  nothing typed in %.1fs -- ending capture",
                             self.config.hid_idle_timeout * 2)
                    break

                for key, _mask in selector.select(timeout=0.05):
                    for event in key.fileobj.read():
                        if event.type != ecodes.EV_KEY:
                            continue
                        before = len(report.keystrokes)
                        source = Path(getattr(key.fileobj, "path", "")).name
                        origin = self._on_key(event, held.setdefault(source, set()),
                                              report, origin, source)
                        if len(report.keystrokes) == before:
                            continue        # a modifier or a key release
                        last_key = time.monotonic()

                        if len(report.keystrokes) - checked_at < LIVE_CHECK_EVERY:
                            continue
                        checked_at = len(report.keystrokes)
                        if self._live_abort(device, report):
                            report.aborted_early = True
                            aborted = True
                            break
                    if aborted:
                        break
        except OSError as exc:
            # The device was unplugged mid-capture, which is itself telling:
            # a drive-by injector is gone in under two seconds.
            log.info("  device left mid-capture: %s", exc)
        finally:
            selector.close()
            report.duration = time.monotonic() - started

    def _on_key(self, event, held: set[str], report: HidReport,
                origin: float | None, source: str = "") -> float | None:
        """One EV_KEY event -> modifier bookkeeping, or a recorded keystroke."""
        code = event.code
        # value: 0 = release, 1 = press, 2 = autorepeat. Autorepeat is the
        # kernel talking, not the device, so it is not evidence.
        if code in MODIFIERS:
            if event.value == 1:
                held.add(MODIFIERS[code])
            elif event.value == 0:
                held.discard(MODIFIERS[code])
            return origin
        if event.value != 1:
            return origin

        # The device's own timestamp, not ours: it is taken in the kernel at
        # interrupt time, so it survives any scheduling delay on our side and
        # is what makes the inter-key statistics trustworthy.
        ts = event.timestamp()
        if origin is None:
            origin = ts

        char, label = decode(code, held)
        keystroke = Keystroke(
            code=code, name=key_name(code), offset=ts - origin,
            modifiers=tuple(sorted(held)), char=char, label=label,
            source=source,
        )
        report.keystrokes.append(keystroke)
        # Real-time: every key goes out as it lands, so a UI can show the
        # payload being typed rather than a summary once it is over.
        self.bus.publish(Topic.SANDBOX_KEYSTROKE, keystroke)
        return origin

    def _live_abort(self, device: UsbDevice, report: HidReport) -> bool:
        """Should we stop now rather than serve out the window?

        Waiting out a twelve-second window on a device that condemned itself
        in the first forty milliseconds is twelve seconds of an attacker's
        hardware authorized on the machine, and the rest of its payload
        running into our buffer while we watch.

        Only a *timing* finding cuts the capture short. Hostile-looking
        content typed at a human rhythm is not urgent -- it is probably the
        person at the keyboard, and yanking their keyboard away mid-sentence
        to ask about it would be worse than letting the window finish.
        """
        timing = stream_timing(report.keystrokes)
        findings = timing_findings(timing, self.config.injection_wpm_threshold)
        trigger = next((f for f in findings if f.severity >= ABORT_AT), None)
        if trigger is None:
            return False
        log.warning("  LIVE DETECTION after %d keystroke(s) in %.0f ms: %s",
                    len(report.keystrokes), report.keystrokes[-1].offset * 1000,
                    trigger.title)
        audit("sandbox.live_detection", uid=device.uid, label=device.label,
              finding=trigger.id, keystrokes=len(report.keystrokes))
        return True

    # -- verdict -----------------------------------------------------------
    def _finish_no_input(self, device: UsbDevice, report: HidReport) -> HidReport:
        report.verdict = Verdict.PROMPT
        report.reason = ("the device was not caged: it exposed no keyboard "
                         "input node, or was already bound to the session")
        return report

    def _conclude(self, device: UsbDevice, report: HidReport) -> None:
        assess(report, self.config.injection_wpm_threshold, self.shortcuts)

        log.warning("CAGE VERDICT %s  %s  score %d/100  (%d keys, %.0f wpm, "
                    "cv %.2f, %.1fs)",
                    report.verdict.value.upper(), device.label, report.score,
                    len(report.keystrokes), report.wpm, report.interval_cv,
                    report.duration)
        if report.transcript:
            log.warning("  payload: %s", report.transcript[:300].replace("\n", " "))
        for layer in report.layers:
            log.warning("  decoded (%s): %s", layer.method, layer.decoded[:300])
        if report.target and report.target.known:
            log.warning("  written for: %s", report.target.name)
        for ioc in report.iocs:
            log.warning("  ioc %-10s %s%s", ioc.kind, ioc.value,
                        "  (sensitive)" if ioc.sensitive else "")
        for f in report.findings:
            log.warning("    [%-8s] +%-3d %s", str(f.severity).upper(), f.weight, f.title)

        audit("sandbox.report", uid=device.uid, label=device.label,
              verdict=report.verdict.value, score=report.score,
              keystrokes=len(report.keystrokes), wpm=round(report.wpm, 1),
              interval_cv=round(report.interval_cv, 4),
              contained=report.contained, aborted_early=report.aborted_early,
              transcript=report.transcript[:2000],
              decoded=report.deobfuscated[:2000] or None,
              target=report.target.name if report.target else None,
              iocs=[i.value for i in report.iocs],
              findings=[f.id for f in report.findings],
              finding_detail=finding_records(report.findings))

        if report.verdict is Verdict.BLOCK and self.config.block_on_injection:
            self._fail_closed(device)
        elif report.verdict is Verdict.PROMPT and self.enforcing:
            # Held for a person. Deauthorized here, under the grab, rather
            # than by the daemon after the report is out: the keyboard must
            # not be live in between.
            device.state = DeviceState.BLOCKED
            if self.authorizer is not None:
                self.authorizer.deauthorize(device)
        elif report.verdict is Verdict.ALLOW:
            device.state = DeviceState.ALLOWED

    def _fail_closed(self, device: UsbDevice) -> None:
        """Cut the device off. Also the exception path: if the cage broke, we
        do not know what the device did, so it does not get to stay."""
        device.state = DeviceState.BLOCKED
        if self.authorizer is not None:
            self.authorizer.deauthorize(device)
