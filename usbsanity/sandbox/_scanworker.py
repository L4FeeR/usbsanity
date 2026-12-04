"""The process that actually touches the untrusted filesystem.

Run inside its own mount namespace by `storage.py`, never directly. It
mounts one block device read-only, walks it, prints the result as JSON and
exits. When it exits the namespace dies with it and the mount goes away --
which is the containment, not a tidy-up step.

It is a separate process for the same reason M4 grabs the evdev node: so
that the untrusted thing is only ever visible to the code examining it. A
mount made in the daemon's own namespace would appear system-wide, where the
desktop's file manager and indexer would reach it, and "sandboxing" a drive
by exposing it to the session is not sandboxing at all.
"""

import json
import os
import subprocess
import sys
import tempfile

# Mount options, every one of them load-bearing:
#   ro       the drive is evidence; we must not alter it
#   nosuid   a setuid root binary on the drive must not become one here
#   nodev    a device node on the drive must not become a device here
#   noexec   nothing on it runs, even by accident
#   noatime  do not write to the drive merely by reading it
MOUNT_OPTIONS = "ro,nosuid,nodev,noexec,noatime"
# Cleaning has to write, so only `ro` goes. Everything that stops the drive
# from acting on this machine -- setuid, device nodes, execution -- stays.
CLEAN_MOUNT_OPTIONS = "rw,nosuid,nodev,noexec,noatime"


def _check_node(node: str) -> str | None:
    """A block device path, never something `mount` could read as an option."""
    if not node.startswith("/dev/") or "\x00" in node:
        return f"refusing {node!r}: not a /dev block device path"
    return None


def _mount(node: str, fstype: str, options: str, prefix: str) -> tuple[str | None, str]:
    """(mountpoint, "") on success, (None, error) otherwise. The `--` ends
    option parsing, so even a path that slipped past the check is a path."""
    bad = _check_node(node)
    if bad:
        return None, bad
    mountpoint = tempfile.mkdtemp(prefix=prefix)
    proc = subprocess.run(["mount", "-t", fstype, "-o", options, "--", node, mountpoint],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        os.rmdir(mountpoint)
        return None, f"mount failed: {proc.stderr.strip()[:200]}"
    return mountpoint, ""


def mount_and_scan(node: str, fstype: str) -> dict:
    from .filescan import scan_tree

    mountpoint, err = _mount(node, fstype, MOUNT_OPTIONS, "usbsanity-")
    if mountpoint is None:
        return {"error": err}

    try:
        # The volume label is what a shortcut worm names its decoy after.
        label = subprocess.run(["blkid", "-o", "value", "-s", "LABEL", node],
                               capture_output=True, text=True).stdout.strip()
        result = scan_tree(mountpoint, label=label)
        return {"ok": True, **result.to_dict()}
    finally:
        subprocess.run(["umount", "-l", mountpoint],
                       capture_output=True, text=True)
        try:
            os.rmdir(mountpoint)       # empty once unmounted; /tmp is shared
        except OSError:
            pass


def mount_and_clean(node: str, fstype: str, quarantine: str, device: dict) -> dict:
    """Scan, and if a shortcut worm is there, quarantine it. One partition."""
    from .disinfect import apply_clean, plan_clean
    from .filescan import scan_tree

    mountpoint, err = _mount(node, fstype, CLEAN_MOUNT_OPTIONS, "usbsanity-clean-")
    if mountpoint is None:
        return {"error": err}
    try:
        label = subprocess.run(["blkid", "-o", "value", "-s", "LABEL", node],
                               capture_output=True, text=True).stdout.strip()
        result = scan_tree(mountpoint, label=label)
        if not result.infection:
            return {"ok": True, "infected": False}
        plan = plan_clean(mountpoint, result.infection)
        outcome = apply_clean(mountpoint, plan, quarantine, device=device)
        return {"infected": True, "plan": plan.to_dict(), **outcome.to_dict()}
    finally:
        # Not lazy: the writes must reach the stick before anyone pulls it.
        if subprocess.run(["umount", mountpoint], capture_output=True).returncode:
            subprocess.run(["umount", "-l", mountpoint], capture_output=True)
        try:
            os.rmdir(mountpoint)       # empty once unmounted; /tmp is shared
        except OSError:
            pass


def main(argv: list[str]) -> int:
    if argv[:1] == ["--clean"] and len(argv) in (4, 5):
        try:
            device = json.loads(argv[4]) if len(argv) == 5 else {}
            payload = mount_and_clean(argv[1], argv[2], argv[3], device)
        except Exception as exc:                  # never hang the parent
            payload = {"error": f"{type(exc).__name__}: {exc}"}
        print(json.dumps(payload, default=str))
        return 0
    if len(argv) != 2:
        print(json.dumps({"error": "usage: _scanworker <node> <fstype> | "
                                   "--clean <node> <fstype> <quarantine> [device]"}))
        return 2
    try:
        payload = mount_and_scan(argv[0], argv[1])
    except Exception as exc:                      # never hang the parent
        payload = {"error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(payload, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
