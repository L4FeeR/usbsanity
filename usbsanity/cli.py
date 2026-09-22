"""Command line interface.

Every module gets a subcommand here so it can be exercised on its own, without
the daemon. That is how you demo and debug a single module in isolation.
"""

import argparse
import os
import sys
from pathlib import Path

from .core import log as logmod
from .core.config import Config
from .core.models import Severity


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
    if args.verbose:
        config.log_level = "DEBUG"
    logmod.setup(config.log_level)

    if config.interceptor.enforce and os.geteuid() != 0:
        print(f"{C['red']}--enforce needs root. Re-run with sudo, or drop the "
              f"flag to watch in observe-only mode.{C['r']}", file=sys.stderr)
        return 1

    try:
        Daemon(config).run()
    except RuntimeError as exc:
        # Missing dependency or a refused sysfs write -- both are the
        # user's to fix, so say so plainly rather than dumping a traceback.
        print(f"{C['red']}{exc}{C['r']}", file=sys.stderr)
        return 1
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    from .interceptor import unlock_all

    logmod.setup("INFO")
    if os.geteuid() != 0:
        print(f"{C['red']}unlock needs root (sudo usbsanity unlock){C['r']}",
              file=sys.stderr)
        return 1
    n = unlock_all()
    print(f"{C['grn']}restored default authorization on {n} controller(s){C['r']}")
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


def _set_authorization(devpath: str, allow: bool) -> int:
    """Back `allow` and `block`: flip one device's authorization by hand."""
    from .interceptor import Authorizer
    from .interceptor.monitor import basic_device

    logmod.setup("INFO")
    if os.geteuid() != 0:
        action = "allow" if allow else "block"
        print(f"{C['red']}{action} needs root (sudo){C['r']}", file=sys.stderr)
        return 1

    path = Path("/sys/bus/usb/devices") / devpath
    if not path.exists():
        print(f"{C['red']}no such device: {devpath}{C['r']}", file=sys.stderr)
        return 1
    dev = basic_device(path)
    if dev is None:
        print(f"{C['red']}{devpath} is not a USB device node{C['r']}", file=sys.stderr)
        return 1

    authorizer = Authorizer(enforce=True)
    ok = authorizer.authorize(dev) if allow else authorizer.deauthorize(dev)
    return 0 if ok else 1


def cmd_allow(args: argparse.Namespace) -> int:
    return _set_authorization(args.devpath, allow=True)


def cmd_block(args: argparse.Namespace) -> int:
    return _set_authorization(args.devpath, allow=False)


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
    s.set_defaults(func=cmd_allow)

    s = sub.add_parser("block", help="deauthorize one device (root)")
    s.add_argument("devpath", help="port path, e.g. 4-2")
    s.set_defaults(func=cmd_block)

    s = sub.add_parser("unlock", help="emergency: re-open every USB controller")
    s.set_defaults(func=cmd_unlock)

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
