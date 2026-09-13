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
