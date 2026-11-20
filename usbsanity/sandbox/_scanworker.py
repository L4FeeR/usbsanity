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


def mount_and_scan(node: str, fstype: str) -> dict:
    from .filescan import scan_tree

    mountpoint = tempfile.mkdtemp(prefix="usbsanity-")
    cmd = ["mount", "-t", fstype, "-o", MOUNT_OPTIONS, node, mountpoint]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        return {"error": f"mount failed: {proc.stderr.strip()[:200]}"}

    try:
        result = scan_tree(mountpoint)
        return {"ok": True, **result.to_dict()}
    finally:
        subprocess.run(["umount", "-l", mountpoint],
                       capture_output=True, text=True)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(json.dumps({"error": "usage: _scanworker <node> <fstype>"}))
        return 2
    try:
        payload = mount_and_scan(argv[0], argv[1])
    except Exception as exc:                      # never hang the parent
        payload = {"error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(payload, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
