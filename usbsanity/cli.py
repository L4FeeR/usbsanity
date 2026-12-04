"""Command line interface.

Every module gets a subcommand here so it can be exercised on its own, without
the daemon. That is how you demo and debug a single module in isolation.
"""

import argparse
import os
import sys
from pathlib import Path

from .core import log as logmod
from .core.config import Config, LOG_DIR
from .core.events import Topic
from .core.models import Verdict


C = {
    "dim": "\033[38;5;245m", "red": "\033[38;5;210m", "grn": "\033[38;5;114m",
    "yel": "\033[38;5;215m", "blu": "\033[38;5;117m", "mag": "\033[38;5;183m",
    "bold": "\033[1m", "r": "\033[0m",
}
if not sys.stdout.isatty():
    C = dict.fromkeys(C, "")


def cmd_status(args: argparse.Namespace) -> int:
    from .interceptor import connected_devices, is_authorized, root_hubs
    from .interceptor.monitor import basic_device

    print(f"{C['bold']}USBSanity — bus status{C['r']}")
    print(f"{C['dim']}running as {'root' if os.geteuid() == 0 else 'user (read-only)'}{C['r']}\n")

    print(f"{C['bold']}Controllers{C['r']}")
    for hub in root_hubs():
        default = (hub / "authorized_default").read_text().strip()
        gated = default == "0"
        tint = C["yel"] if gated else C["grn"]
        state = "GATED (new devices arrive blocked)" if gated else "open"
        print(f"  {hub.name:<6} {tint}{state}{C['r']}")

    print(f"\n{C['bold']}Connected devices{C['r']}")
    devs = connected_devices()
    if not devs:
        print(f"  {C['dim']}none{C['r']}")
    for path in devs:
        dev = basic_device(path)
        if dev is None:
            continue
        ok = is_authorized(path)
        tint = C["grn"] if ok else C["red"]
        mark = "authorized" if ok else "BLOCKED"
        print(f"  {dev.devpath:<8} {C['blu']}{dev.vid_pid}{C['r']}  "
              f"{dev.label[:40]:<40} {tint}{mark}{C['r']}")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    from .interceptor import connected_devices
    from .interceptor.monitor import basic_device
    from .profiler import profile_device

    for path in connected_devices():
        dev = basic_device(path)
        if dev is None:
            continue
        print(f"{C['bold']}{dev.label}{C['r']}  {C['dim']}({dev.vid_pid}){C['r']}")
        print(f"  syspath    {dev.syspath}")
        print(f"  port       {dev.devpath}  bus {dev.busnum} dev {dev.devnum}")
        print(f"  serial     {dev.serial or '<none>'}")
        print(f"  class      {dev.device_class:#04x}/{dev.device_subclass:#04x}"
              f"/{dev.device_protocol:#04x}")
        print(f"  usb        {dev.usb_version}  {dev.speed} Mbps  "
              f"{dev.max_power_ma} mA  {dev.num_configurations} config(s)")
        print(f"  uid        {dev.uid}")
        profile_device(dev)
        print(f"  classes    {dev.class_summary}")
        for cfg in dev.configurations:
            print(f"  config {cfg.value}   {len(cfg.interfaces)} interface descriptor(s), "
                  f"{cfg.max_power_ma} mA")
            for iface in cfg.interfaces:
                extra = f"  hid_report={iface.hid_report_length}B" if iface.hid_report_length else ""
                print(f"    {C['dim']}{iface.describe()}  "
                      f"endpoints={len(iface.endpoints)}{extra}{C['r']}")
        if dev.profile_error:
            print(f"  {C['red']}descriptor problem: {dev.profile_error}{C['r']}")
        print()
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    from .daemon import Daemon

    config = Config.load(args.config)
    if args.enforce:
        config.interceptor.enforce = True
    if args.no_notify:
        config.notify.enabled = False
    if args.verbose:
        config.log_level = "DEBUG"
    if logmod.setup_audited(config.log_level) is None:
        print(f"{C['dim']}audit trail off: {LOG_DIR} is not writable "
              f"(run as root to record evidence for `usbsanity report`){C['r']}",
              file=sys.stderr)

    if config.interceptor.enforce and os.geteuid() != 0:
        print(f"{C['red']}--enforce needs root. Re-run with sudo, or drop the "
              f"flag to watch in observe-only mode.{C['r']}", file=sys.stderr)
        return 1

    try:
        daemon = Daemon(config)
        daemon.bus.subscribe(
            Topic.SANDBOX_REPORT,
            lambda event: _show_capture(event, show_keys=args.keys))
        if args.live:
            _echo_live(daemon.bus)
        daemon.run()
    except RuntimeError as exc:
        # Missing dependency or a refused sysfs write -- both are the
        # user's to fix, so say so plainly rather than dumping a traceback.
        print(f"{C['red']}{exc}{C['r']}", file=sys.stderr)
        return 1
    return 0


def _echo_live(bus) -> None:
    """Print keys as the caged device types them. One node per device, so a
    payload typed into two keyboards at once does not echo as `bbaasshh`."""
    shown: dict[str, str] = {}

    def started(event) -> None:
        shown.clear()
        print(f"\n{C['yel']}── live from the cage ──{C['r']}", flush=True)

    def key(event) -> None:
        k = event.payload
        if shown.setdefault("node", k.source) != k.source:
            return
        sys.stdout.write(f"{C['mag']}{k.char or '[' + k.label + ']'}{C['r']}")
        sys.stdout.flush()

    bus.subscribe(Topic.SANDBOX_STARTED, started)
    bus.subscribe(Topic.SANDBOX_KEYSTROKE, key)


def _attempted(report) -> list[tuple[str, str]]:
    """What the payload tried to do, as (kind, text) pairs: hotkeys it
    pressed, commands it ran (text then ENTER), and text left unsubmitted."""
    from .sandbox import timeline
    from .sandbox.decoder import streams

    parts = [s for s in streams(report.keystrokes) if s]
    if not parts:
        return []
    out: list[tuple[str, str]] = []
    pending = ""
    for step in timeline(max(parts, key=len)):
        if step.kind == "key" and step.text == "ENTER":
            if pending.strip():
                out.append(("run", pending.strip()))
            pending = ""
        elif step.kind == "key":
            if pending.strip():
                out.append(("typed", pending.strip()))
                pending = ""
            if step.note:
                out.append(("key", f"[{step.text}]  {step.note}"))
        else:
            pending += step.text
    if pending.strip():
        out.append(("typed", pending.strip()))
    # A retrying payload repeats itself; say each thing once.
    return [x for i, x in enumerate(out) if x not in out[:i]]


def _print_keys(report) -> None:
    """Every key the device sent, as the kernel delivered it: when, which
    key, its raw evdev code, what was held with it, and what it produces."""
    from .sandbox.decoder import streams

    parts = [s for s in streams(report.keystrokes) if s]
    if not parts:
        return
    keys = max(parts, key=len)
    print(f"  {C['bold']}every key it sent{C['r']}  {C['dim']}({len(keys)} keys"
          + (f", from {keys[0].source}" if keys[0].source else "")
          + f"){C['r']}")
    print(f"    {C['dim']}{'time':>9}  {'key':<16} {'code':>4}  {'held':<12} "
          f"produces{C['r']}")
    prev = None
    for k in keys:
        gap = "" if prev is None else f"{(k.offset - prev) * 1000:5.0f}ms"
        prev = k.offset
        held = "+".join(k.modifiers) or "-"
        out = repr(k.char) if k.char else f"[{k.label}]"
        print(f"    {C['dim']}+{k.offset:7.3f}s{C['r']}  {k.name:<16} {k.code:>4}  "
              f"{held:<12} {C['mag']}{out}{C['r']}  {C['dim']}{gap}{C['r']}")
    if len(parts) > 1:
        print(f"    {C['dim']}({len(parts) - 1} other keyboard interface(s) sent "
              f"the same at the same time; saved in the capture file){C['r']}")
    print()


def _show_capture(event, show_keys: bool = False) -> None:
    """The demo view: a caged device's payload, laid out for a person.

    Leads with what the attack was trying to do, in words, because that is
    the question anyone watching asks first. The evidence follows.
    """
    from .core.models import Severity
    from .sandbox import intent_findings

    report = event.payload
    if not report.keystrokes:
        return
    blocked = report.verdict is Verdict.BLOCK
    critical = report.max_severity >= Severity.CRITICAL
    tint = C["red"] if blocked or critical else C["yel"]
    level = "CRITICAL" if critical else str(report.max_severity).upper()
    title = (f"{level} · HID ATTACK BLOCKED" if blocked
             else f"{level} · KEYBOARD INPUT HELD")
    bar = "═" * 64
    print(f"\n{tint}{C['bold']}{bar}\n  {title}\n{bar}{C['r']}\n")

    attempted = _attempted(report)
    if attempted:
        print(f"  {C['bold']}what it was trying to do{C['r']}")
        for kind, text in attempted:
            if kind == "run":
                print(f"    {C['red']}$ {text}{C['r']}")
            elif kind == "key":
                print(f"    {C['yel']}{text}{C['r']}")
            else:
                print(f"    {C['dim']}typed, never submitted:{C['r']} {text}")
            if kind != "key":
                for f in intent_findings(text):
                    print(f"      {C['red']}↳ {f.title}{C['r']}{C['dim']}: "
                          f"{f.detail.split(' Matched:')[0]}{C['r']}")
        nodes = len({k.source for k in report.keystrokes})
        if nodes > 1:
            print(f"    {C['dim']}(typed into {nodes} keyboard interfaces at "
                  f"once){C['r']}")
        for layer in report.layers:
            print(f"    {C['dim']}hidden inside it ({layer.method}):{C['r']} "
                  f"{C['red']}{layer.decoded[:110]}{C['r']}")
        print()

    if show_keys:
        _print_keys(report)
    _print_report(report, show_timeline=True)
    if blocked:
        state = ("none of it reached the system" if report.contained
                 else "WARNING: these keystrokes were NOT contained")
        print(f"  {tint}{C['bold']}→ BLOCKED.{C['r']} {tint}The device is cut off, "
              f"and {state}.{C['r']}")
    elif report.verdict is Verdict.PROMPT:
        print(f"  {tint}→ HELD for your decision: sudo usbsanity allow|block "
              f"{report.device.devpath}{C['r']}")
    print(f"{tint}{bar}{C['r']}\n", flush=True)


def _print_timeline(report) -> None:
    """The payload, step by step, with the clock running.

    This is the view that answers "what did it actually do": each line is a
    run of typed text or a single meaningful key, stamped with how long after
    the first keystroke it happened. ENTER gets its own line because that is
    the moment a typed string became a command that ran.
    """
    from .sandbox import timeline
    from .sandbox.decoder import streams

    # One input node only: two interleaved copies would read as `bbaasshh`.
    parts = [s for s in streams(report.keystrokes) if s]
    steps = timeline(max(parts, key=len)) if parts else []
    if not steps:
        return
    print(f"\n  {C['bold']}what it typed{C['r']}  "
          f"{C['dim']}({len(report.keystrokes)} keystrokes){C['r']}")
    for step in steps:
        stamp = f"{C['dim']}+{step.offset:6.3f}s{C['r']}"
        if step.kind == "key":
            note = f"  {C['dim']}← {step.note}{C['r']}" if step.note else ""
            print(f"    {stamp}  {C['yel']}[{step.text}]{C['r']}{note}")
        else:
            text = step.text if len(step.text) <= 96 else step.text[:95] + "…"
            print(f"    {stamp}  {C['mag']}{text}{C['r']}")


def _print_report(report, show_timeline: bool = False) -> None:
    """Render one cage report: what it typed, how fast, and the conclusion."""
    dev = report.device
    verdict = report.verdict.value
    tint = C[VERDICT_COLOR.get(verdict, "dim")]
    rate = "—" if report.wpm == float("inf") else f"{report.wpm:.0f}"

    print(f"{C['bold']}{dev.label}{C['r']}  {C['dim']}({dev.vid_pid} on {dev.devpath}){C['r']}")
    print(f"  {tint}{verdict.upper():<8}{C['r']} score {report.score:>3}/100  "
          f"{tint}{'#' * (report.score // 5)}{C['r']}")
    print(f"  {C['dim']}{report.reason}{C['r']}")
    print(f"  {len(report.keystrokes)} keystrokes  ·  {rate} wpm  ·  "
          f"{report.interval_cv:.0%} timing variation  ·  {report.duration:.2f}s")
    contained = (f"{C['grn']}contained{C['r']}" if report.contained
                 else f"{C['red']}NOT contained{C['r']}")
    print(f"  keystrokes {contained}"
          + (f"  ·  {C['yel']}cut off mid-payload{C['r']}" if report.aborted_early else ""))
    if report.blocked_on_arrival:
        print(f"  {C['dim']}already blocked on its descriptors; caged only to "
              f"record the payload{C['r']}")
    if show_timeline:
        _print_timeline(report)
    elif report.transcript:
        print(f"\n  {C['bold']}payload{C['r']}")
        for line in report.transcript.splitlines():
            print(f"    {C['mag']}{line}{C['r']}")
    if report.layers:
        print(f"\n  {C['bold']}what it was hiding{C['r']}")
        for layer in report.layers:
            indent = "  " * (layer.depth - 1)
            print(f"    {indent}{C['dim']}{layer.method}{C['r']} →  "
                  f"{C['grn']}{layer.decoded[:110]}{C['r']}")

    if report.shortcuts:
        print(f"\n  {C['bold']}shortcuts it triggered{C['r']}")
        for s in report.shortcuts:
            where = "on this machine" if s.source != "common" else "common shortcut"
            print(f"    {C['yel']}{s.chord:<18}{C['r']} {s.action}  "
                  f"{C['dim']}({where}){C['r']}")

    if report.iocs:
        print(f"\n  {C['bold']}indicators{C['r']}")
        for ioc in report.iocs:
            mark = f"{C['red']}!{C['r']}" if ioc.sensitive else " "
            print(f"    {mark} {C['dim']}{ioc.kind:<10}{C['r']} {ioc.value}")

    if report.target is not None and report.target.known:
        print(f"\n  {C['bold']}written for{C['r']} {report.target.name}  "
              f"{C['dim']}({', '.join(report.target.evidence)}){C['r']}")

    if report.findings:
        print()
    for f in report.findings:
        sev = str(f.severity)
        stint = C[SEVERITY_COLOR.get(sev, "dim")]
        print(f"    {stint}[{sev:<8}]{C['r']} +{f.weight:<3} {f.title}")
        if f.attack:
            print(f"               {C['dim']}ATT&CK: {', '.join(f.attack)}{C['r']}")
    print()


def cmd_replay(args: argparse.Namespace) -> int:
    """Run the cage's judgement over synthetic keystroke streams.

    The counterpart to `simulate` for M3: it exercises decoding, timing,
    intent and the verdict with no attack hardware and no USB port involved.
    """
    from .core.models import HidReport
    from .sandbox import load_shortcuts
    from .sandbox.hid import assess
    from .sandbox.payloads import PAYLOADS

    logmod.setup("WARNING")
    config = Config.load(args.config)
    shortcuts = load_shortcuts()

    if args.list:
        for name, (_fn, dev, desc) in PAYLOADS.items():
            print(f"  {C['bold']}{name:<16}{C['r']} {desc}")
        return 0

    chosen = [args.name] if args.name else list(PAYLOADS)
    unknown = [n for n in chosen if n not in PAYLOADS]
    if unknown:
        print(f"{C['red']}unknown payload: {unknown[0]}{C['r']}", file=sys.stderr)
        print(f"try: usbsanity replay --list", file=sys.stderr)
        return 1

    print(f"{C['bold']}USBSanity — replayed keystroke payloads{C['r']}\n")
    for name in chosen:
        builder, device, desc = PAYLOADS[name]
        print(f"{C['dim']}--- {name}: {desc} ---{C['r']}")
        report = HidReport(device=device, keystrokes=builder(), contained=True)
        assess(report, config.sandbox.injection_wpm_threshold, shortcuts)
        _print_report(report, show_timeline=args.timeline)
        if args.notify:
            from .core.events import EventBus
            from .notify import Notifier
            notifier = Notifier(EventBus(), config.notify,
                                enforcing=config.interceptor.enforce)
            notifier.register()
            notifier.deliver(report)
            notifier.stop()
    return 0


def _print_storage(report) -> None:
    """Render one drive scan: what is on it, what is lying, what it calls."""
    dev = report.device
    tint = C[VERDICT_COLOR.get(report.verdict.value, "dim")]

    print(f"{C['bold']}{dev.label}{C['r']}  {C['dim']}({dev.vid_pid} on {dev.devpath}){C['r']}")
    print(f"  {tint}{report.verdict.value.upper():<8}{C['r']} score {report.score:>3}/100  "
          f"{tint}{'#' * (report.score // 5)}{C['r']}")
    print(f"  {C['dim']}{report.reason}{C['r']}")
    where = ", ".join(report.partitions) or "directory"
    print(f"  {report.files_scanned} file(s) scanned  ·  {where}"
          + (f"  ·  {report.duration:.2f}s" if report.duration else ""))
    if report.error:
        print(f"  {C['red']}{report.error}{C['r']}")
    if report.truncated:
        print(f"  {C['yel']}scan hit its limit — the drive may hold more{C['r']}")

    if report.notable:
        print(f"\n  {C['bold']}files worth a look{C['r']}")
        for f in report.notable[:12]:
            kind = f"{C['dim']}{f.magic or 'file'}{C['r']}"
            print(f"    {C['mag']}{f.path:<34}{C['r']} {kind}")
            if f.note:
                print(f"      {C['dim']}{f.note}{C['r']}")

    if report.iocs:
        print(f"\n  {C['bold']}indicators{C['r']}")
        for ioc in report.iocs:
            mark = f"{C['red']}!{C['r']}" if ioc.sensitive else " "
            print(f"    {mark} {C['dim']}{ioc.kind:<10}{C['r']} {ioc.value}")

    worm = next((f for f in report.findings if f.id == "fs.shortcut_worm"), None)
    if worm is not None:
        # The one finding whose detail the user must read: what it is, where
        # their files went, and how to clean the drive.
        import textwrap
        print(f"\n  {C['red']}{C['bold']}!! {worm.title}{C['r']}")
        for line in textwrap.wrap(worm.detail, 76):
            print(f"     {line}")

    if report.findings:
        print()
    for f in report.findings:
        sev = str(f.severity)
        stint = C[SEVERITY_COLOR.get(sev, "dim")]
        print(f"    {stint}[{sev:<8}]{C['r']} +{f.weight:<3} {f.title}")
        if f.attack:
            print(f"               {C['dim']}ATT&CK: {', '.join(f.attack)}{C['r']}")
    print()


def cmd_scanfs(args: argparse.Namespace) -> int:
    """Scan a directory as if it were a mounted drive. Needs no root.

    The content analysis is the same code the storage sandbox runs inside
    its mount namespace, so this exercises and demonstrates M6 without a
    hostile flash drive or a kernel mount.
    """
    import tempfile

    from .core.models import StorageReport
    from .sandbox.filescan import scan_tree
    from .sandbox.payloads import make_sample_drive
    from .sandbox.storage import assess_storage

    logmod.setup("WARNING")
    config = Config.load(args.config)

    if args.sample_worm:
        from .sandbox.payloads import make_shortcut_worm_drive
        target = Path(tempfile.mkdtemp(prefix="usbsanity-sample-")) / "MYDRIVE"
        make_shortcut_worm_drive(target, label="MYDRIVE")
        print(f"{C['dim']}built a shortcut-worm drive at {target}{C['r']}\n")
    elif args.sample:
        target = Path(tempfile.mkdtemp(prefix="usbsanity-sample-"))
        make_sample_drive(target)
        print(f"{C['dim']}built a synthetic drive at {target}{C['r']}\n")
    elif args.path:
        target = Path(args.path)
        if not target.is_dir():
            print(f"{C['red']}not a directory: {target}{C['r']}", file=sys.stderr)
            return 1
    else:
        print(f"{C['red']}give a directory, or --sample{C['r']}", file=sys.stderr)
        return 1

    from .sandbox.payloads import _device
    device = _device("0781", "5581", "SanDisk", "Cruzer Blade", "9-2")
    # A udisks mount point is named after the volume label.
    result = scan_tree(target, label=target.name)
    report = StorageReport(
        device=device, files_scanned=result.files_scanned,
        truncated=result.truncated, notable=result.notable,
        findings=result.findings, iocs=result.iocs,
        partitions=[str(target)], mounted=True,
    )
    assess_storage(report)

    print(f"{C['bold']}USBSanity — drive contents{C['r']}\n")
    _print_storage(report)

    if args.notify:
        from .core.events import EventBus
        from .notify import Notifier
        notifier = Notifier(EventBus(), config.notify, enforcing=True)
        notifier.register()
        notifier.deliver(report)
        notifier.stop()
    return 1 if report.verdict is not Verdict.ALLOW else 0


def cmd_inspect(args: argparse.Namespace) -> int:
    """Mount one connected drive read-only, in isolation, and read it (root)."""
    from .core.events import EventBus
    from .interceptor import Authorizer
    from .interceptor.monitor import basic_device
    from .notify import Notifier
    from .profiler import profile_device
    from .sandbox import StorageCage

    logmod.setup_audited("DEBUG" if args.verbose else "INFO")
    if os.geteuid() != 0:
        print(f"{C['red']}inspect needs root: it authorizes the device and "
              f"mounts it (sudo){C['r']}", file=sys.stderr)
        return 1

    path = Path("/sys/bus/usb/devices") / args.devpath
    dev = basic_device(path) if path.exists() else None
    if dev is None:
        print(f"{C['red']}no such USB device: {args.devpath}{C['r']}", file=sys.stderr)
        return 1
    profile_device(dev)
    if not dev.has_storage:
        print(f"{C['yel']}{dev.label} declares no mass-storage interface{C['r']}",
              file=sys.stderr)
        return 1

    config = Config.load(args.config)
    bus = EventBus()
    notifier = Notifier(bus, config.notify, enforcing=True)
    if not args.no_notify:
        notifier.register()

    cage = StorageCage(bus, config.sandbox, authorizer=Authorizer(enforce=True),
                       enforcing=True)
    print(f"{C['yel']}mounting {dev.label} read-only in a private namespace…{C['r']}\n")
    report = cage.inspect(dev)
    print()
    _print_storage(report)
    if not args.no_notify:
        notifier.deliver(report)
        notifier.stop()
    return 1 if report.verdict is not Verdict.ALLOW else 0


def cmd_cage(args: argparse.Namespace) -> int:
    """Put one named device in the keystroke cage, right now.

    Explicit because the user named the device: this runs even in
    observe-only mode, where the automatic path deliberately will not grab a
    keyboard the session is already using.
    """
    from .core.events import EventBus, Topic
    from .interceptor import Authorizer
    from .interceptor.monitor import basic_device
    from .notify import Notifier
    from .profiler import profile_device
    from .sandbox import KeystrokeCage, load_shortcuts

    logmod.setup_audited("DEBUG" if args.verbose else "INFO")
    if os.geteuid() != 0:
        print(f"{C['red']}cage needs root: it authorizes the device, grabs its "
              f"input node, and may block it (sudo){C['r']}", file=sys.stderr)
        return 1

    path = Path("/sys/bus/usb/devices") / args.devpath
    dev = basic_device(path) if path.exists() else None
    if dev is None:
        print(f"{C['red']}no such USB device: {args.devpath}{C['r']}", file=sys.stderr)
        return 1
    profile_device(dev)

    config = Config.load(args.config)
    # The user named this device, so the observe-only guard does not apply.
    config.sandbox.observe_capture = True
    if args.seconds:
        config.sandbox.hid_capture_seconds = args.seconds

    bus = EventBus()
    notifier = Notifier(bus, config.notify, enforcing=True)
    if not args.no_notify:
        notifier.register()

    if args.live:
        def echo(event) -> None:
            k = event.payload
            sys.stdout.write(f"{C['mag']}{k.char or '[' + k.label + ']'}{C['r']}")
            sys.stdout.flush()
        bus.subscribe(Topic.SANDBOX_KEYSTROKE, echo)

    cage = KeystrokeCage(bus, config.sandbox, authorizer=Authorizer(enforce=True),
                         enforcing=True, shortcuts=load_shortcuts())

    print(f"{C['yel']}caging {dev.label} ({dev.vid_pid}) for up to "
          f"{config.sandbox.hid_capture_seconds:.0f}s — type on it now{C['r']}\n")
    try:
        report = cage.inspect(dev)
    except RuntimeError as exc:
        print(f"{C['red']}{exc}{C['r']}", file=sys.stderr)
        return 1
    finally:
        if args.live:
            print()

    print()
    _print_report(report, show_timeline=not args.no_timeline)
    if not args.no_notify:
        notifier.deliver(report)
        notifier.stop()
    return 1 if report.verdict is not Verdict.ALLOW else 0


def cmd_notify_test(args: argparse.Namespace) -> int:
    """Prove the desktop alert path works, without waiting for a real device.

    Worth its own command: the failure this catches is a root daemon that
    cannot reach the user's session bus, and that stays invisible right up
    until the one moment an alert actually mattered.
    """
    from .analyzer import analyze
    from .analyzer.samples import SAMPLES
    from .core.events import EventBus
    from .notify import Notifier, find_sessions

    logmod.setup("INFO")
    config = Config.load(args.config)

    if args.sample not in SAMPLES:
        print(f"{C['red']}unknown sample: {args.sample}{C['r']}", file=sys.stderr)
        print(f"try: usbsanity simulate --list", file=sys.stderr)
        return 1

    sessions = find_sessions(config.notify.user)
    if not sessions:
        print(f"{C['red']}no desktop session found{C['r']}", file=sys.stderr)
        print(f"{C['dim']}looked for a session bus at /run/user/<uid>/bus. If the "
              f"daemon runs as root under systemd, set notify.user in "
              f"config.toml.{C['r']}", file=sys.stderr)
        return 1
    for session in sessions:
        print(f"  notifying {C['bold']}{session.username}{C['r']} "
              f"{C['dim']}(uid {session.uid}, {session.bus_address}){C['r']}")

    builder, _desc = SAMPLES[args.sample]
    assessment = analyze(builder())

    # Bypass the bus and the worker thread: this command is testing the
    # transport, and a synchronous send is what makes the exit code mean
    # something.
    notifier = Notifier(EventBus(), config.notify, enforcing=False)
    notifier.sessions = sessions
    decision = notifier.deliver(assessment)
    if decision == "filtered":
        print(f"{C['yel']}nothing sent{C['r']} — {args.sample} is verdict "
              f"{assessment.verdict.value} (score {assessment.score}/100), which "
              f"notify.verdicts does not cover. Try a noisier sample: "
              f"usbsanity notify-test badusb")
        return 0
    print(f"{C['grn']}sent{C['r']} — verdict {assessment.verdict.value}, "
          f"score {assessment.score}/100")
    return 0


def _ui_render(message: dict, socket_path: str) -> None:
    """Print one UI-stream message as a line a person can read.

    The terminal counterpart to the PyQt6 window: the same socket, the
    same events, laid out for a scrollback instead of a panel. Also the thing
    you watch when the graphical UI misbehaves.
    """
    kind = message.get("type")
    if kind == "snapshot":
        held = message.get("held", [])
        if not held:
            print(f"{C['dim']}connected — nothing held right now{C['r']}")
        for h in held:
            print(f"{C['yel']}HELD{C['r']} {h['devpath']:<8} {C['blu']}{h['vid_pid']}"
                  f"{C['r']}  {h['label']}  {C['dim']}{h['reason']}{C['r']}")
        # Replay the recent backlog so a late follower sees what it missed.
        for recent in message.get("recent", []):
            _ui_render(recent, socket_path)
        return
    if kind == "error":
        print(f"{C['red']}server: {message.get('reason')}{C['r']}", file=sys.stderr)
        return
    if kind != "event":
        return

    topic, p = message.get("topic", ""), message.get("payload") or {}
    dev = p.get("device", {}) if isinstance(p, dict) else {}
    who = f"{dev.get('label', '?')} {C['dim']}({dev.get('vid_pid', '?')} on " \
          f"{dev.get('devpath', '?')}){C['r']}"
    if topic == Topic.DEVICE_ANALYZED:
        v = p.get("verdict", "?")
        tint = C[VERDICT_COLOR.get(v, "dim")]
        print(f"{tint}{v.upper():<8}{C['r']} {who}  score {p.get('score', 0)}/100"
              f"  {C['dim']}{p.get('reason', '')}{C['r']}")
    elif topic == Topic.POLICY_DECISION:
        v = p.get("verdict", "?")
        tint = C[VERDICT_COLOR.get(v, "dim")]
        held = f"  {C['yel']}← decide: usbsanity ui --allow {dev.get('devpath')} | " \
               f"--block {dev.get('devpath')}{C['r']}" if v == "prompt" else ""
        print(f"{C['bold']}→ {tint}{v.upper()}{C['r']} {who}  "
              f"{C['dim']}{p.get('reason', '')}{C['r']}{held}")
    elif topic in (Topic.SANDBOX_REPORT, Topic.SANDBOX_STORAGE):
        v = p.get("verdict", "?")
        tint = C[VERDICT_COLOR.get(v, "dim")]
        extra = (f"{len(p.get('keystrokes', []))} keystrokes"
                 if topic == Topic.SANDBOX_REPORT
                 else f"{p.get('files_scanned', 0)} files")
        print(f"{tint}{v.upper():<8}{C['r']} {who}  {C['dim']}sandbox: {extra} — "
              f"{p.get('reason', '')}{C['r']}")
        transcript = p.get("transcript") if isinstance(p, dict) else ""
        if transcript:
            for line in transcript.splitlines()[:6]:
                print(f"    {C['mag']}{line}{C['r']}")
        for s in (p.get("shortcuts") or [])[:6]:
            print(f"    {C['yel']}{s['chord']}{C['r']} {C['dim']}→ {s['action']}{C['r']}")
    elif topic == Topic.DEVICE_REMOVED:
        print(f"{C['dim']}removed   {who}{C['r']}")


def cmd_ui(args: argparse.Namespace) -> int:
    """The on-screen UI (M8): a live view of what the daemon is doing, with
    allow/block/clean. Opens the PyQt6 window, or follows in the terminal.
    """
    from .ipc import EventClient

    logmod.setup("WARNING")
    config = Config.load(args.config)
    socket_path = args.socket or config.socket_path

    # One-shot: decide a held device from the command line, over the same
    # socket the panel uses. Handy for scripts and for keybindings.
    if args.allow or args.block or args.clean or args.scan:
        try:
            with EventClient(socket_path).connect(timeout=5) as client:
                if args.scan:
                    client.scan(args.scan)
                elif args.clean:
                    client.clean(args.clean)
                else:
                    (client.allow if args.allow else client.block)(args.allow or args.block)
                # Give the server a moment to answer with an error if it refuses.
                client._sock.settimeout(0.5)
                for msg in client.messages():
                    if msg.get("type") == "error":
                        print(f"{C['red']}{msg['reason']}{C['r']}", file=sys.stderr)
                        return 1
                    break
        except (OSError, RuntimeError) as exc:
            print(f"{C['red']}cannot reach the daemon on {socket_path}: {exc}{C['r']}",
                  file=sys.stderr)
            return 1
        return 0

    # The graphical front-end (PyQt6), unless asked to stay in the terminal.
    if not args.follow:
        if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
            print(f"{C['yel']}run the UI as yourself, not with sudo: the daemon is "
                  f"root, the window should not be{C['r']}", file=sys.stderr)
        has_display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") \
            or os.environ.get("QT_QPA_PLATFORM")
        try:
            from .ui.qt import run as run_qt
        except ImportError as exc:
            print(f"{C['yel']}the window needs PyQt6 ({exc.name or exc} missing): "
                  f"pip install 'usbsanity[ui]' or your distro's python-pyqt6 / "
                  f"python3-pyqt6 package. Following in the terminal instead."
                  f"{C['r']}", file=sys.stderr)
        else:
            if has_display:
                return run_qt(socket_path, demo=args.demo, theme=args.theme,
                              oled=args.oled)
            print(f"{C['yel']}no graphical session (DISPLAY / WAYLAND_DISPLAY unset); "
                  f"following in the terminal instead.{C['r']}", file=sys.stderr)
    if args.demo:
        print(f"{C['red']}--demo needs the window (PyQt6 and a display){C['r']}",
              file=sys.stderr)
        return 1

    # Terminal follow mode: stream the socket to stdout.
    print(f"{C['bold']}USBSanity — live{C['r']}  {C['dim']}{socket_path} "
          f"(Ctrl+C to quit){C['r']}\n")
    try:
        with EventClient(socket_path).connect(timeout=5) as client:
            for message in client.messages():
                _ui_render(message, socket_path)
    except (OSError, RuntimeError) as exc:
        print(f"{C['red']}cannot reach the daemon on {socket_path}: {exc}{C['r']}\n"
              f"{C['dim']}is it running?  sudo usbsanity watch --enforce{C['r']}",
              file=sys.stderr)
        return 1
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    from .interceptor import unlock_all

    logmod.setup_audited("INFO")
    if os.geteuid() != 0:
        print(f"{C['red']}unlock needs root (sudo usbsanity unlock){C['r']}",
              file=sys.stderr)
        return 1
    n = unlock_all()
    print(f"{C['grn']}restored default authorization on {n} controller(s){C['r']}")
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    """Remove a shortcut worm from a drive you have mounted. Needs no root:
    a drive the desktop mounted for you is writable by you."""
    import tempfile
    import textwrap

    from .sandbox.disinfect import apply_clean, default_quarantine_dir, plan_clean
    from .sandbox.filescan import scan_tree

    logmod.setup_audited("WARNING")
    if args.sample:
        from .sandbox.payloads import make_shortcut_worm_drive
        target = Path(tempfile.mkdtemp(prefix="usbsanity-sample-")) / "MYDRIVE"
        make_shortcut_worm_drive(target, label="MYDRIVE")
        print(f"{C['dim']}built an infected sample drive at {target}{C['r']}\n")
    elif args.path:
        target = Path(args.path)
    else:
        print(f"{C['red']}give the drive's mount point, or --sample{C['r']}", file=sys.stderr)
        return 1
    if not target.is_dir():
        print(f"{C['red']}not a directory: {target}{C['r']}", file=sys.stderr)
        return 1

    print(f"{C['dim']}scanning {target} ...{C['r']}")
    result = scan_tree(target, label=target.name)
    if not result.infection:
        print(f"{C['grn']}no shortcut virus found on {target}{C['r']}")
        if result.findings:
            print(f"{C['dim']}(other findings exist -- see `usbsanity scanfs "
                  f"{target}`; clean only removes the shortcut worm){C['r']}")
        return 0

    plan = plan_clean(target, result.infection)
    qroot = Path(args.quarantine) if args.quarantine else default_quarantine_dir()
    print(f"\n{C['red']}{C['bold']}USB shortcut virus found{C['r']}\n")
    print(f"{C['bold']}Will move to quarantine{C['r']}  {C['dim']}({qroot}){C['r']}")
    for item in plan.quarantine:
        print(f"  {C['red']}-{C['r']} {item.path:<44} {C['dim']}{item.reason}{C['r']}")
    for d in plan.remove_dirs:
        print(f"  {C['red']}-{C['r']} {d + '/':<44} {C['dim']}removed if left empty{C['r']}")
    if plan.keep:
        print(f"\n{C['bold']}Will not touch{C['r']} (your files)")
        for k in plan.keep:
            print(f"  {C['grn']}+{C['r']} {k}/")
    print()

    if args.dry_run:
        print(f"{C['dim']}dry run: nothing changed{C['r']}")
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print(f"{C['yel']}not a terminal: re-run with --yes to clean{C['r']}")
            return 1
        if input("Clean this drive? [y/N] ").strip().lower() not in ("y", "yes"):
            print("nothing changed")
            return 0

    outcome = apply_clean(target, plan, qroot)
    logmod.audit("storage.cleaned", label=target.name, path=str(target),
                 moved=len(outcome.moved), failed=len(outcome.failed),
                 quarantine=outcome.quarantine,
                 files=[m["original"] for m in outcome.moved],
                 user=os.environ.get("SUDO_USER") or os.environ.get("USER"))
    print(f"{C['grn']}moved {len(outcome.moved)} file(s) to {outcome.quarantine}{C['r']}")
    for f in outcome.failed:
        print(f"  {C['red']}failed{C['r']} {f['path']}: {f['error']}")
    if outcome.unhide_supported:
        print(f"{C['grn']}unhid {outcome.unhidden} file(s)/folder(s){C['r']}")
    else:
        print(textwrap.fill(
            "This filesystem does not expose hidden/system flags to Linux. If "
            "your files look missing on Windows, run once there (X = the drive "
            "letter): attrib -h -s -r /s /d X:\\*  -- safe now the virus is gone.",
            76, initial_indent="  ", subsequent_indent="  "))

    after = scan_tree(target, label=target.name)
    if after.infection:
        print(f"\n{C['red']}still infected -- see `usbsanity scanfs {target}`{C['r']}")
        return 2
    print(f"\n{C['grn']}{C['bold']}drive is clean of the shortcut virus{C['r']}")
    return 0 if outcome.ok else 2


# -- M9: forensics ------------------------------------------------------------
def _forensic_source(args: argparse.Namespace):
    """(log path, captures dir, incidents, system records, load result) for
    the forensics commands, or None after printing why not."""
    import tempfile
    from .forensics import build_incidents, filter_events, load_events, parse_when

    logmod.setup("WARNING")
    if args.sample:
        from .forensics.samples import write_sample_log
        log_path = write_sample_log(Path(tempfile.mkdtemp(prefix="usbsanity-sample-")))
        print(f"{C['dim']}using a generated sample log: {log_path}{C['r']}\n",
              file=sys.stderr)
    else:
        log_path = Path(args.log) if args.log else LOG_DIR / "events.jsonl"
    captures = Path(args.captures) if getattr(args, "captures", None) \
        else log_path.parent / "captures"

    try:
        loaded = load_events(log_path)
    except FileNotFoundError:
        print(f"{C['red']}no audit log at {log_path}{C['r']}", file=sys.stderr)
        print(f"{C['dim']}it is written by `sudo usbsanity watch`; pass --log FILE "
              f"for another one, or --sample to try this on a generated log{C['r']}",
              file=sys.stderr)
        return None
    if loaded.skipped:
        print(f"{C['yel']}skipped {loaded.skipped} unreadable line(s) in "
              f"{log_path}{C['r']}", file=sys.stderr)

    try:
        since = parse_when(args.since) if getattr(args, "since", None) else None
        until = parse_when(args.until) if getattr(args, "until", None) else None
    except ValueError as exc:
        print(f"{C['red']}{exc}{C['r']}", file=sys.stderr)
        return None
    records = filter_events(loaded.records, since=since, until=until)
    incidents, system = build_incidents(records)
    return log_path, captures, incidents, system, loaded


def _clock(epoch: float, with_date: bool = True) -> str:
    import time
    return time.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S",
                         time.localtime(epoch))


def cmd_timeline(args: argparse.Namespace) -> int:
    """Every audited event, oldest first, in plain English."""
    from .forensics import describe

    src = _forensic_source(args)
    if src is None:
        return 1
    _log, _caps, incidents, system, _loaded = src
    if args.incident:
        from .forensics import select_incident
        inc = select_incident(incidents, args.incident)
        if inc is None:
            print(f"{C['red']}no incident matches {args.incident!r}{C['r']}", file=sys.stderr)
            return 1
        rows = inc.records
    else:
        rows = sorted(system + [r for i in incidents for r in i.records],
                      key=lambda r: r["ts"])
        if args.uid:
            rows = [r for r in rows if args.uid in str(r.get("uid", ""))]
    if args.json:
        import json
        for r in rows:
            print(json.dumps(r, default=str))
        return 0

    tint = {"device.blocked": "red", "sandbox.live_detection": "red",
            "device.authorized": "grn", "device.detected": "blu",
            "operator.decision": "mag", "gate.unlocked": "yel"}
    number = {id(r): i.number for i in incidents for r in i.records}
    # Not every record carries a label (policy.decision has only uid and
    # fingerprint); the incident knows it from the detection record.
    names = {id(r): i.label for i in incidents for r in i.records}
    day = None
    for r in rows:
        d = _clock(r["ts"])[:10]
        if d != day:
            day = d
            print(f"{C['bold']}{d}{C['r']}")
        n = number.get(id(r))
        tag = f"#{n:<3}" if n else "    "
        c = C[tint.get(r["event"], "dim")]
        label = f"{str(names.get(id(r), r.get('label', '')))[:22]:<22} "
        print(f"  {_clock(r['ts'], False)} {C['dim']}{tag}{C['r']} {label}"
              f"{c}{r['event']:<24}{C['r']} {describe(r)}")
    if not rows:
        print(f"{C['dim']}no events in range{C['r']}")
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    """One line per device plug-in, worst first if asked."""
    src = _forensic_source(args)
    if src is None:
        return 1
    _log, _caps, incidents, _system, _loaded = src
    shown = [i for i in incidents if i.notable] if args.notable else incidents
    if args.json:
        import json
        print(json.dumps([i.summary() for i in shown], indent=2, default=str))
        return 0
    if not shown:
        print(f"{C['dim']}no incidents{' worth attention' if args.notable else ''}{C['r']}")
        return 0
    print(f"{C['bold']}  #   first seen           device                      "
          f"score  verdict  outcome     ATT&CK{C['r']}")
    for i in shown:
        v = i.verdict or "—"
        vt = C[VERDICT_COLOR.get(v, "dim")]
        ot = C["red"] if i.outcome == "blocked" else C["grn"] \
            if i.outcome == "authorized" else C["yel"]
        score = f"{i.score:>3}" if i.score is not None else "  —"
        print(f"  {i.number:<3} {_clock(i.start)}  {i.label[:27]:<27} {score}   "
              f"{vt}{v.upper():<8}{C['r']} {ot}{i.outcome:<11}{C['r']} "
              f"{C['dim']}{', '.join(i.attack)}{C['r']}")
    print(f"\n{C['dim']}full report: usbsanity report <#>{C['r']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Export one incident as a Markdown or JSON report, or verify one."""
    from .forensics import RENDERERS, build_report, select_incident, verify_report

    if args.verify:
        # Verification must see the whole log, never a time-filtered slice.
        args.since = args.until = None
    src = _forensic_source(args)
    if src is None:
        return 1
    log_path, captures, incidents, system, _loaded = src

    if args.verify:
        try:
            text = Path(args.verify).read_text()
            v = verify_report(text, incidents)
        except (OSError, ValueError) as exc:
            print(f"{C['red']}cannot verify: {exc}{C['r']}", file=sys.stderr)
            return 1
        mark = (f"{C['grn']}ok{C['r']}", f"{C['red']}FAILED{C['r']}")
        print(f"report records match its own hash  {mark[0 if v.embedded_ok else 1]}")
        found = (f"incident #{v.matched.number} ({v.matched.label})"
                 if v.matched else "no matching incident")
        print(f"log {log_path} contains them     "
              f"{mark[0 if v.matched else 1]}  {C['dim']}{found}{C['r']}")
        return 0 if v.ok else 2

    inc = select_incident(incidents, args.incident)
    if inc is None:
        what = f"matches {args.incident!r}" if args.incident else "in this log"
        print(f"{C['red']}no incident {what}{C['r']}  "
              f"{C['dim']}(list them: usbsanity incidents){C['r']}", file=sys.stderr)
        return 1
    fmt = args.format or ("json" if args.output and args.output.endswith(".json") else "md")
    text = RENDERERS[fmt](build_report(inc, system, log_path, captures))
    if args.output:
        out = Path(args.output)
        out.write_text(text)
        print(f"{C['grn']}incident #{inc.number} ({inc.label}) written to {out}{C['r']}")
    else:
        sys.stdout.write(text)
    return 0


SEVERITY_COLOR = {
    "critical": "red", "high": "red", "medium": "yel", "low": "blu", "info": "dim",
}
VERDICT_COLOR = {
    "allow": "grn", "block": "red", "inspect": "yel", "prompt": "mag", "pending": "dim",
}


def _print_assessment(assessment) -> None:
    """Render one assessment: the device, its score, and every reason."""
    dev = assessment.device
    verdict = assessment.verdict.value
    tint = C[VERDICT_COLOR.get(verdict, "dim")]
    bar = "#" * (assessment.score // 5)

    print(f"{C['bold']}{dev.label}{C['r']}  {C['dim']}({dev.vid_pid} on {dev.devpath}){C['r']}")
    print(f"  {tint}{verdict.upper():<8}{C['r']} score {assessment.score:>3}/100  "
          f"{tint}{bar}{C['r']}")
    print(f"  {C['dim']}{assessment.reason}{C['r']}")
    print(f"  interfaces: {dev.class_summary or 'unknown'}")
    for f in assessment.findings:
        sev = str(f.severity)
        stint = C[SEVERITY_COLOR.get(sev, "dim")]
        print(f"    {stint}[{sev:<8}]{C['r']} +{f.weight:<3} {f.title}")
        if f.attack:
            print(f"               {C['dim']}ATT&CK: {', '.join(f.attack)}{C['r']}")
    print()


def cmd_scan(args: argparse.Namespace) -> int:
    """Profile and analyse every connected device. Needs no root."""
    from .analyzer import analyze
    from .interceptor import connected_devices
    from .interceptor.monitor import basic_device
    from .profiler import profile_device

    logmod.setup("WARNING")  # keep the report clean; findings are the output
    devices = connected_devices()
    if not devices:
        print(f"{C['dim']}no USB devices connected{C['r']}")
        return 0

    print(f"{C['bold']}USBSanity — scan of {len(devices)} connected device(s){C['r']}\n")
    worst = 0
    for path in devices:
        dev = basic_device(path)
        if dev is None:
            continue
        assessment = analyze(profile_device(dev))
        worst = max(worst, assessment.score)
        _print_assessment(assessment)
    return 1 if worst >= 70 else 0


def cmd_simulate(args: argparse.Namespace) -> int:
    """Run the analyzer against synthetic devices, including attack hardware.

    This is how the detection is demonstrated without owning a Rubber Ducky,
    and how the BadUSB rules stay testable with no hardware at all.
    """
    from .analyzer import analyze
    from .analyzer.samples import SAMPLES

    logmod.setup("WARNING")
    if args.list:
        for name, (_fn, desc) in SAMPLES.items():
            print(f"  {C['bold']}{name:<12}{C['r']} {desc}")
        return 0

    chosen = [args.name] if args.name else list(SAMPLES)
    unknown = [n for n in chosen if n not in SAMPLES]
    if unknown:
        print(f"{C['red']}unknown sample: {unknown[0]}{C['r']}", file=sys.stderr)
        print(f"try: usbsanity simulate --list", file=sys.stderr)
        return 1

    print(f"{C['bold']}USBSanity — simulated devices{C['r']}\n")
    for name in chosen:
        builder, desc = SAMPLES[name]
        print(f"{C['dim']}--- {name}: {desc} ---{C['r']}")
        _print_assessment(analyze(builder()))
    return 0


def _set_authorization(args: argparse.Namespace, allow: bool) -> int:
    """Back `allow` and `block`: decide one device by hand, and optionally
    make the decision stick (`--remember`, or `--model` for a whole model)."""
    import re
    from .interceptor import Authorizer
    from .interceptor.monitor import basic_device
    from .policy import ALLOW, BLOCK, PolicyError, PolicyStore, Rule
    from .profiler import profile_device

    logmod.setup_audited("INFO")
    action = "allow" if allow else "block"
    if os.geteuid() != 0:
        print(f"{C['red']}{action} needs root (sudo){C['r']}", file=sys.stderr)
        return 1

    config = Config.load(args.config)
    store = PolicyStore(config.policy.rules_path)
    model = getattr(args, "model", False)

    # `block --model 05ac:12a8` needs no device present: blocking a model you
    # read about is as reasonable as blocking one you are holding.
    if model and re.fullmatch(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{4}", args.devpath):
        rule = store.add(Rule.for_model(args.devpath, BLOCK, note=args.note))
        print(f"{C['grn']}rule {rule.id} saved:{C['r']} {rule.describe()}")
        return 0

    path = Path("/sys/bus/usb/devices") / args.devpath
    if not path.exists():
        print(f"{C['red']}no such device: {args.devpath}{C['r']}", file=sys.stderr)
        return 1
    dev = basic_device(path)
    if dev is None:
        print(f"{C['red']}{args.devpath} is not a USB device node{C['r']}", file=sys.stderr)
        return 1

    if args.remember or model:
        # Saved before acting, so a running daemon that sees the device
        # change state already knows why.
        profile_device(dev)
        try:
            rule = (Rule.for_model(dev.vid_pid, BLOCK, label=dev.label, note=args.note)
                    if model else
                    Rule.for_device(dev, ALLOW if allow else BLOCK, note=args.note))
        except PolicyError as exc:
            print(f"{C['red']}not saved: {exc}{C['r']}", file=sys.stderr)
            return 1
        store.add(rule)
        print(f"{C['grn']}rule {rule.id} saved:{C['r']} {rule.describe()}")
        if allow and dev.has_keyboard and not config.policy.pin_skips_cage:
            print(f"{C['dim']}it can type, so the cage still checks it on each "
                  f"plug-in (policy.pin_skips_cage){C['r']}")

    logmod.audit("operator.decision", uid=dev.uid, label=dev.label,
                 devpath=dev.devpath, action=action,
                 remember=bool(args.remember or model), note=args.note,
                 user=os.environ.get("SUDO_USER") or None)
    authorizer = Authorizer(enforce=True)
    ok = authorizer.authorize(dev) if allow else authorizer.deauthorize(dev)
    return 0 if ok else 1


def cmd_allow(args: argparse.Namespace) -> int:
    return _set_authorization(args, allow=True)


def cmd_block(args: argparse.Namespace) -> int:
    return _set_authorization(args, allow=False)


def cmd_rules(args: argparse.Namespace) -> int:
    """List the saved rules, or remove one."""
    import time
    from .policy import ALLOW, PolicyStore

    config = Config.load(args.config)
    if args.remove:
        if os.geteuid() != 0:
            print(f"{C['red']}removing a rule needs root (sudo){C['r']}", file=sys.stderr)
            return 1
        rule = PolicyStore(config.policy.rules_path).remove(args.remove)
        if rule is None:
            print(f"{C['red']}no single rule matches {args.remove!r}{C['r']}",
                  file=sys.stderr)
            return 1
        print(f"removed {rule.id}: {rule.describe()}")
        return 0

    logmod.setup("WARNING")
    store = PolicyStore(config.policy.rules_path)
    if not store.rules:
        print(f"{C['dim']}no rules in {store.path}{C['r']}")
        return 0
    print(f"{C['bold']}USBSanity — {len(store.rules)} rule(s){C['r']}  "
          f"{C['dim']}{store.path}{C['r']}\n")
    for r in store.rules:
        tint = C["grn"] if r.action == ALLOW else C["red"]
        when = time.strftime("%Y-%m-%d", time.localtime(r.created)) if r.created else "?"
        print(f"  {C['dim']}{r.id}{C['r']}  {tint}{r.action.upper():<5}{C['r']} "
              f"{r.scope:<6} {r.describe()}  {C['dim']}{when}"
              f"{'  ' + r.note if r.note else ''}{C['r']}")
    return 0


def cmd_pending(args: argparse.Namespace) -> int:
    """What a running daemon is holding for a decision."""
    import time
    from .policy import read_pending

    config = Config.load(args.config)
    held = read_pending(config.policy.pending_path)
    if not held:
        print(f"{C['dim']}nothing is waiting for a decision{C['r']}")
        return 0
    print(f"{C['bold']}USBSanity — {len(held)} device(s) held{C['r']}\n")
    for h in held:
        age = int(time.time() - h.get("since", time.time()))
        print(f"  {C['yel']}{h['devpath']:<8}{C['r']} {C['blu']}{h['vid_pid']}{C['r']}  "
              f"{h['label']}  {C['dim']}({age}s, {h['stage']}){C['r']}")
        print(f"           {h['interfaces'] or 'unknown interfaces'}")
        print(f"           {C['dim']}{h['reason']}{C['r']}")
    print(f"\n{C['dim']}decide with: sudo usbsanity allow|block <devpath> "
          f"[--remember]{C['r']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="usbsanity",
        description="Analyse USB devices before the kernel is allowed to trust them.",
    )
    p.add_argument("-c", "--config", type=Path, help="path to config.toml")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("status", help="show gate state and connected devices")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("devices", help="detailed dump of every connected device")
    s.set_defaults(func=cmd_devices)

    s = sub.add_parser("watch", help="run the detection pipeline")
    s.add_argument("--enforce", action="store_true",
                   help="actually gate the bus (root). Without it, observe only.")
    s.add_argument("--no-notify", action="store_true",
                   help="suppress desktop notifications for this run")
    s.add_argument("--live", action="store_true",
                   help="echo a caged device's keystrokes as they arrive")
    s.add_argument("--keys", action="store_true",
                   help="after a capture, list every key the device sent")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("scan", help="profile and risk-score every connected device")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("simulate",
                       help="run the analyzer against synthetic attack devices")
    s.add_argument("name", nargs="?", help="one sample name (default: all)")
    s.add_argument("--list", action="store_true", help="list available samples")
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("allow", help="authorize one held device (root)")
    s.add_argument("devpath", help="port path, e.g. 4-2")
    s.add_argument("--remember", action="store_true",
                   help="pin this exact device so it is allowed from now on")
    s.add_argument("--note", default="", help="why, kept with the rule")
    s.set_defaults(func=cmd_allow)

    s = sub.add_parser("block", help="deauthorize one device (root)")
    s.add_argument("devpath", help="port path (4-2), or vid:pid with --model")
    s.add_argument("--remember", action="store_true",
                   help="block this exact device from now on")
    s.add_argument("--model", action="store_true",
                   help="block every device with this vendor:product id")
    s.add_argument("--note", default="", help="why, kept with the rule")
    s.set_defaults(func=cmd_block)

    s = sub.add_parser("rules", help="list saved allow/block rules")
    s.add_argument("--remove", metavar="ID", help="delete one rule (root)")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("pending", help="list devices held waiting for a decision")
    s.set_defaults(func=cmd_pending)

    s = sub.add_parser("replay",
                       help="run the cage's judgement over synthetic payloads")
    s.add_argument("name", nargs="?", help="one payload name (default: all)")
    s.add_argument("--list", action="store_true", help="list available payloads")
    s.add_argument("--timeline", action="store_true",
                   help="show the payload keystroke by keystroke, with timings")
    s.add_argument("--notify", action="store_true",
                   help="also send the desktop alert each one would produce")
    s.set_defaults(func=cmd_replay)

    s = sub.add_parser("cage",
                       help="hold one device and record what it types (root)")
    s.add_argument("devpath", help="port path, e.g. 4-2")
    s.add_argument("--seconds", type=float, help="override the capture window")
    s.add_argument("--live", action="store_true",
                   help="echo keystrokes to the terminal as they arrive")
    s.add_argument("--no-timeline", action="store_true",
                   help="print the payload as one line instead of a timeline")
    s.add_argument("--no-notify", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_cage)

    s = sub.add_parser("scanfs",
                       help="scan a directory as if it were a mounted drive")
    s.add_argument("path", nargs="?", help="directory to scan")
    s.add_argument("--sample", action="store_true",
                   help="build and scan a synthetic malicious drive")
    s.add_argument("--sample-worm", action="store_true",
                   help="build and scan a drive infected by a USB shortcut virus")
    s.add_argument("--notify", action="store_true",
                   help="also send the desktop alert it would produce")
    s.set_defaults(func=cmd_scanfs)

    s = sub.add_parser("inspect",
                       help="mount one connected drive read-only and read it (root)")
    s.add_argument("devpath", help="port path, e.g. 4-2")
    s.add_argument("--no-notify", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_inspect)

    s = sub.add_parser("notify-test",
                       help="send a sample desktop alert to check the notify path")
    s.add_argument("sample", nargs="?", default="ducky",
                   help="which simulated device to alert about")
    s.set_defaults(func=cmd_notify_test)

    s = sub.add_parser("ui", help="on-screen UI: watch the daemon live and "
                       "allow/block held devices")
    s.add_argument("--follow", action="store_true",
                   help="stay in the terminal instead of opening the window")
    s.add_argument("--demo", action="store_true",
                   help="open the window with sample alerts -- no daemon, no root")
    s.add_argument("--theme", choices=["mocha", "macchiato", "frappe", "latte"],
                   help="Catppuccin flavour (default: the last one you picked, else mocha)")
    s.add_argument("--oled", action=argparse.BooleanOptionalAction, default=None,
                   help="pure black backgrounds for OLED screens (dark flavours)")
    s.add_argument("--socket", help="path to the daemon's UI socket "
                   "(default: config socket_path)")
    s.add_argument("--allow", metavar="DEVPATH",
                   help="one-shot: tell the daemon to allow a held device")
    s.add_argument("--block", metavar="DEVPATH",
                   help="one-shot: tell the daemon to block a held device")
    s.add_argument("--scan", metavar="DEVPATH",
                   help="one-shot: tell the daemon to read a drive's files now")
    s.add_argument("--clean", metavar="DEVPATH",
                   help="one-shot: tell the daemon to remove a shortcut virus "
                        "from a drive it blocked")
    s.set_defaults(func=cmd_ui)

    s = sub.add_parser("clean", help="remove a USB shortcut virus from a mounted "
                       "drive (quarantined, never deleted)")
    s.add_argument("path", nargs="?", help="where the drive is mounted, e.g. "
                   "/run/media/$USER/LABEL")
    s.add_argument("--yes", "-y", action="store_true",
                   help="do it without asking (default: show the plan, then ask)")
    s.add_argument("--dry-run", action="store_true",
                   help="only show what would be done")
    s.add_argument("--quarantine", metavar="DIR",
                   help="where removed files go (default: ~/.local/share/usbsanity/"
                        "quarantine, or /var/lib/usbsanity/quarantine as root)")
    s.add_argument("--sample", action="store_true",
                   help="build a synthetic infected drive and clean that")
    s.set_defaults(func=cmd_clean)

    s = sub.add_parser("unlock", help="emergency: re-open every USB controller")
    s.set_defaults(func=cmd_unlock)

    # M9: forensics. All read-only, all work on a copied-off log too.
    def forensic(s, window: bool = True) -> None:
        s.add_argument("--log", help="audit log to read "
                       "(default: /var/log/usbsanity/events.jsonl)")
        s.add_argument("--sample", action="store_true",
                       help="use a generated demo log (no hardware, no root)")
        if window:
            s.add_argument("--since", help="only events after: 30m, 2h, 7d or an ISO time")
            s.add_argument("--until", help="only events before: same formats")

    s = sub.add_parser("timeline", help="every audited event, in plain English")
    forensic(s)
    s.add_argument("--incident", metavar="N|UID",
                   help="only one incident (number from `incidents`, or a uid/label)")
    s.add_argument("--uid", help="only events about this device uid (substring)")
    s.add_argument("--json", action="store_true", help="raw JSON Lines")
    s.set_defaults(func=cmd_timeline)

    s = sub.add_parser("incidents", help="one line per device plug-in, from the audit log")
    forensic(s)
    s.add_argument("--notable", action="store_true",
                   help="only incidents that were not a plain allow")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_incidents)

    s = sub.add_parser("report", help="export an incident report (Markdown or JSON)")
    forensic(s)
    s.add_argument("incident", nargs="?",
                   help="incident number, or part of a uid/label (default: latest)")
    s.add_argument("-f", "--format", choices=["md", "json"],
                   help="default: md, or json when -o ends in .json")
    s.add_argument("-o", "--output", help="write to this file instead of stdout")
    s.add_argument("--captures", help="directory of keystroke captures "
                   "(default: next to the log)")
    s.add_argument("--verify", metavar="REPORT",
                   help="check a saved report against the log instead")
    s.set_defaults(func=cmd_report)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except PermissionError as exc:
        print(f"{C['red']}permission denied: {exc}{C['r']}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
