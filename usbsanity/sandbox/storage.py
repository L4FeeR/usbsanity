"""M6 -- the storage sandbox.

M4 answers "what does this device do when it can type". This answers "what
is on it" -- the other half of what a dropped USB stick is for. The two
attacks are delivered differently and converge on the same thing: getting
code onto the machine, which is why the file contents here go through M5's
intent rules rather than a second set that could disagree with them.

The honest caveat, and it is a bigger one than M4's:

  Mounting a filesystem means running kernel filesystem code over bytes an
  attacker chose. That is a real and well-exercised attack surface -- the
  ext4, NTFS and FAT drivers have all had memory-corruption bugs reachable
  from a crafted image. USBSanity cannot make that risk go away, and a tool
  that claimed otherwise would be lying.

  What it does instead is bound it: mount read-only with nosuid/nodev/noexec
  inside a throwaway mount namespace, refuse filesystem types that have no
  business being on a USB stick, and never let the mount appear in the
  session. The residual risk is the kernel driver itself, and the way to
  avoid that entirely is not to mount at all -- which is what USBSanity does
  by default, since `inspect_storage` is opt-in.

When the desktop mounts a drive anyway -- observe-only mode, or a drive let
through without `inspect_storage` -- its files are read through *that* mount
(`scan_mounted`). The filesystem driver has already run over the drive by
then, so reading files through it adds nothing to the exposure, and it is
the only way a USB shortcut virus on an ordinary-looking stick is noticed.
"""

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from ..core.config import SandboxConfig
from ..core.events import EventBus, Topic
from ..core.log import audit, finding_records, get_logger
from ..core.models import DeviceState, Finding, Severity, StorageReport, UsbDevice, Verdict
from .filescan import ScanResult, ScannedFile

log = get_logger("sandbox.storage")

# Filesystems a removable drive legitimately uses. Everything else is
# refused rather than mounted: an ext4 stick is plausible, a squashfs or
# btrfs one on a drive handed to you is not, and each driver we decline to
# invoke is attack surface we never touch.
ALLOWED_FS = {"vfat", "exfat", "ntfs", "ntfs3", "ext2", "ext3", "ext4",
              "iso9660", "udf", "hfsplus"}
NODE_POLL_INTERVAL = 0.01


def block_nodes(device: UsbDevice) -> list[Path]:
    """Every block device this USB device exposes, partitions preferred.

    Read out of sysfs, which is the kernel's own parentage record, rather
    than by guessing at /dev names that a second drive could collide with.
    """
    root = Path(device.syspath)
    if not root.is_dir():
        return []
    disks: list[Path] = []
    for iface in sorted(root.glob(f"{device.devpath}:*")):
        for block in sorted(iface.rglob("block/*")):
            if block.is_dir() and (block / "dev").exists():
                disks.append(block)

    nodes: list[Path] = []
    for disk in disks:
        # Partitions are children of the disk directory and carry a `partition`
        # file. Mount those; a partitioned disk itself is not mountable.
        partitions = sorted(p for p in disk.iterdir()
                            if p.is_dir() and (p / "partition").exists())
        targets = partitions or [disk]
        for target in targets:
            node = Path("/dev") / target.name
            if node.exists() and node not in nodes:
                nodes.append(node)
    return nodes


def parse_mountinfo(text: str) -> list[tuple[str, str, str]]:
    """(source, mountpoint, fstype) for every line of /proc/*/mountinfo.

    Mount points are octal-escaped there (`/run/media/me/My\\040Drive`), so
    they are unescaped; a malformed line is skipped.
    """
    out = []
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lf, rf = left.split(), right.split()
        if len(lf) < 5 or len(rf) < 2:
            continue
        unescape = lambda s: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)
        out.append((unescape(rf[1]), unescape(lf[4]), rf[0]))
    return out


def mounted_partitions(device: UsbDevice,
                       mountinfo: str | None = None) -> list[tuple[Path, str, str]]:
    """(node, mountpoint, fstype) for each of the device's partitions the
    session has mounted -- the first mount point of each, to scan it once."""
    nodes = {os.path.realpath(n): n for n in block_nodes(device)}
    if not nodes:
        return []
    if mountinfo is None:
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text()
        except OSError:
            return []
    found: list[tuple[Path, str, str]] = []
    seen: set[str] = set()
    for source, mountpoint, fstype in parse_mountinfo(mountinfo):
        real = os.path.realpath(source) if source.startswith("/") else source
        if real in nodes and real not in seen and fstype in ALLOWED_FS:
            seen.add(real)
            found.append((nodes[real], mountpoint, fstype))
    return found


def probe_filesystem(node: Path) -> str:
    """What filesystem does the kernel think this is? Empty if unknown."""
    blkid = shutil.which("blkid")
    if blkid is None:
        return ""
    proc = subprocess.run([blkid, "-o", "value", "-s", "TYPE", str(node)],
                          capture_output=True, text=True)
    return proc.stdout.strip().lower() if proc.returncode == 0 else ""


def isolated_scan(node: Path, fstype: str, timeout: float) -> ScanResult | str:
    """Mount and scan one partition in a throwaway mount namespace.

    Returns a ScanResult, or a string explaining why there isn't one.
    """
    unshare = shutil.which("unshare")
    if unshare is None:
        return "unshare is not available (install util-linux)"

    cmd = [
        unshare, "--mount", "--propagation", "private", "--",
        "python3", "-m", "usbsanity.sandbox._scanworker", str(node), fstype,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        # A filesystem built to make the walk never finish. The namespace
        # dies with the killed child, so the mount goes with it.
        return f"scan timed out after {timeout:.0f}s"
    except OSError as exc:
        return f"could not start the scan worker: {exc}"

    if proc.returncode != 0:
        return f"scan worker exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return "scan worker produced no usable output"
    if "error" in payload:
        return str(payload["error"])
    return _rebuild(payload)


class _Cleaned:
    """Bus payload for STORAGE_CLEANED: carries `to_dict` like every other
    payload, so the IPC server streams it without special cases."""

    def __init__(self, data: dict) -> None:
        self.data = data

    def to_dict(self) -> dict:
        return self.data


def isolated_clean(node: Path, fstype: str, quarantine: Path, device: UsbDevice,
                   timeout: float) -> dict:
    """Mount one partition read-write in a throwaway namespace and clean it."""
    unshare = shutil.which("unshare")
    if unshare is None:
        return {"error": "unshare is not available (install util-linux)"}
    ident = {"uid": device.uid, "label": device.label, "vid_pid": device.vid_pid}
    cmd = [unshare, "--mount", "--propagation", "private", "--",
           "python3", "-m", "usbsanity.sandbox._scanworker", "--clean",
           str(node), fstype, str(quarantine), json.dumps(ident)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"error": f"cleaning timed out after {timeout:.0f}s"}
    except OSError as exc:
        return {"error": f"could not start the clean worker: {exc}"}
    try:
        return json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {"error": f"clean worker produced no usable output "
                         f"(exit {proc.returncode}: {proc.stderr.strip()[:200]})"}


def _rebuild(payload: dict) -> ScanResult:
    """Rebuild a ScanResult from the worker's JSON.

    The worker runs in another process, so everything crosses as plain data.
    That is a feature: nothing the untrusted filesystem produced arrives here
    as a live Python object.
    """
    from .intel import Ioc

    result = ScanResult(
        files_scanned=int(payload.get("files_scanned", 0)),
        bytes_read=int(payload.get("bytes_read", 0)),
        truncated=bool(payload.get("truncated", False)),
        infection=payload.get("infection") if isinstance(payload.get("infection"),
                                                         dict) else None,
    )
    for f in payload.get("findings", []):
        result.findings.append(Finding(
            id=str(f.get("id", "fs.unknown")),
            title=str(f.get("title", "")),
            severity=Severity[str(f.get("severity", "info")).upper()],
            detail=str(f.get("detail", "")),
            weight=int(f.get("weight", 0)),
            attack=list(f.get("attack", [])),
        ))
    for n in payload.get("notable", []):
        result.notable.append(ScannedFile(
            path=str(n.get("path", "")), size=int(n.get("size", 0)),
            suffix=Path(str(n.get("path", ""))).suffix.lower(),
            hidden=bool(n.get("hidden", False)),
            magic=str(n.get("magic", "")), note=str(n.get("note", "")),
        ))
    for i in payload.get("iocs", []):
        result.iocs.append(Ioc(kind=str(i.get("kind", "")),
                               value=str(i.get("value", "")),
                               sensitive=bool(i.get("sensitive", False))))
    return result


def assess_storage(report: StorageReport) -> StorageReport:
    """Turn the scan into a verdict. Split out so it can be tested directly."""
    report.findings.sort(key=lambda f: (f.severity, f.weight), reverse=True)
    worst = max((f.severity for f in report.findings), default=Severity.INFO)

    if report.error and not report.findings:
        report.verdict = Verdict.PROMPT
        report.reason = f"the drive could not be examined: {report.error}"
    elif worst >= Severity.HIGH:
        report.verdict = Verdict.BLOCK
        report.reason = (f"{len(report.findings)} problem(s) on the drive, "
                         f"worst: {report.findings[0].title}")
    elif report.findings:
        report.verdict = Verdict.PROMPT
        report.reason = (f"nothing conclusive, but {len(report.findings)} thing(s) "
                         f"worth a look: {report.findings[0].title}")
    else:
        report.verdict = Verdict.ALLOW
        report.reason = (f"scanned {report.files_scanned} file(s); nothing "
                         f"deceptive found")
    return report


class StorageCage:
    """Mounts a device's partitions read-only, in isolation, and reads them."""

    def __init__(self, bus: EventBus, config: SandboxConfig,
                 authorizer=None, enforcing: bool = False) -> None:
        self.bus = bus
        self.config = config
        self.authorizer = authorizer
        self.enforcing = enforcing
        import threading
        self._passive: set[str] = set()
        self._passive_lock = threading.Lock()

    # -- cleaning ------------------------------------------------------------
    def clean_async(self, device: UsbDevice, quarantine: Path,
                    requested_by: int | None = None) -> bool:
        import threading
        threading.Thread(target=self._clean_run, args=(device, quarantine, requested_by),
                         daemon=True, name=f"usbsanity-clean-{device.devpath}").start()
        return True

    def _clean_run(self, device: UsbDevice, quarantine: Path,
                   requested_by: int | None) -> None:
        mounts = mounted_partitions(device)
        try:
            result = (self.clean_mounted(device, mounts, quarantine, requested_by)
                      if mounts else self.clean(device, quarantine, requested_by))
        except Exception:
            log.exception("cleaning %s failed", device.label)
            result = {"device": device.to_dict(), "ok": False,
                      "error": "cleaning crashed; see the daemon log"}
        self.bus.publish(Topic.STORAGE_CLEANED, _Cleaned(result))
        # Look again, and let the policy engine decide on what is actually
        # there now -- never on our say-so. A drive the desktop has mounted
        # is re-read through that mount: mounting it a second time read-only
        # would be refused while it is mounted read-write.
        if mounts:
            report = self.scan_mounted(device, mounts)
            self.bus.publish(Topic.SANDBOX_STORAGE, report)
        else:
            self._run(device)

    # -- through the desktop's own mount --------------------------------------
    def watch_mounted_async(self, device: UsbDevice) -> bool:
        """Wait for the session to mount the drive, then scan it there."""
        import threading
        with self._passive_lock:
            if device.syspath in self._passive:
                return False
            self._passive.add(device.syspath)
        threading.Thread(target=self._watch_mounted, args=(device,), daemon=True,
                         name=f"usbsanity-mounted-{device.devpath}").start()
        return True

    def _watch_mounted(self, device: UsbDevice) -> None:
        try:
            wait = self.config.mounted_wait_seconds
            deadline = time.monotonic() + wait if wait > 0 else None
            mounts: list = []
            while deadline is None or time.monotonic() < deadline:
                if not Path(device.syspath).exists():
                    return                          # unplugged before mounting
                mounts = mounted_partitions(device)
                if mounts:
                    time.sleep(0.5)                 # let the other partitions land
                    mounts = mounted_partitions(device) or mounts
                    break
                time.sleep(1.0 if deadline is None else 0.5)
            if not mounts:
                log.info("  %s was not mounted within %.0fs; its files were not "
                         "read", device.label, self.config.mounted_wait_seconds)
                return
            report = self.scan_mounted(device, mounts)
        except Exception:
            log.exception("scanning %s through its mount failed", device.label)
            return
        finally:
            with self._passive_lock:
                self._passive.discard(device.syspath)
        self.bus.publish(Topic.SANDBOX_STORAGE, report)

    def scan_mounted(self, device: UsbDevice, mounts) -> StorageReport:
        """Read each mounted partition's files where the desktop mounted it."""
        from .filescan import scan_tree

        report = StorageReport(device=device, via="desktop")
        device.state = DeviceState.SANDBOXED
        log.warning("STORAGE  %s [%s] on %s -- reading the files where the desktop "
                    "mounted it", device.label, device.vid_pid, device.devpath)
        audit("storage.started", uid=device.uid, label=device.label, via="desktop")
        started = time.monotonic()
        for node, mountpoint, fstype in mounts:
            report.partitions.append(f"{node.name}:{fstype}")
            report.mountpoints.append(mountpoint)
            try:
                result = scan_tree(mountpoint, label=Path(mountpoint).name)
            except OSError as exc:
                report.error = f"{mountpoint}: {exc}"
                continue
            report.mounted = True
            if result.infection:
                report.infections[node.name] = result.infection
            report.files_scanned += result.files_scanned
            report.truncated = report.truncated or result.truncated
            report.notable += result.notable
            report.findings += result.findings
            for ioc in result.iocs:
                if ioc not in report.iocs:
                    report.iocs.append(ioc)
        report.duration = time.monotonic() - started
        assess_storage(report)
        self._log(report)
        return report

    def clean_mounted(self, device: UsbDevice, mounts, quarantine: Path,
                      requested_by: int | None = None) -> dict:
        """Clean a shortcut worm through the desktop's mount of the drive.

        No mount of our own: the drive is already mounted read-write in the
        session, so the files are quarantined right there.
        """
        from .disinfect import apply_clean, plan_clean
        from .filescan import scan_tree

        log.warning("CLEAN  %s on %s -- removing shortcut virus through the desktop "
                    "mount (requested by uid %s)", device.label, device.devpath,
                    requested_by)
        audit("storage.clean_requested", uid=device.uid, label=device.label,
              requested_by=requested_by, via="desktop")
        ident = {"uid": device.uid, "label": device.label, "vid_pid": device.vid_pid}
        result: dict = {"device": device.to_dict(), "partitions": {}, "ok": False,
                        "moved": 0, "failed": 0, "error": "", "via": "desktop"}
        quarantine.mkdir(parents=True, exist_ok=True)
        files: list[str] = []
        for node, mountpoint, _fstype in mounts:
            scan = scan_tree(mountpoint, label=Path(mountpoint).name)
            if not scan.infection:
                result["partitions"][node.name] = {"infected": False}
                continue
            outcome = apply_clean(mountpoint, plan_clean(mountpoint, scan.infection),
                                  quarantine, device=ident)
            out = {"infected": True, **outcome.to_dict()}
            result["partitions"][node.name] = out
            result["moved"] += len(outcome.moved)
            result["failed"] += len(outcome.failed)
            result["quarantine"] = result.get("quarantine") or outcome.quarantine
            files += [m["original"] for m in outcome.moved]
        result["ok"] = result["moved"] > 0 and result["failed"] == 0
        if not result["moved"] and not result["failed"]:
            result["error"] = "no shortcut virus found on the mounted drive"
        result.setdefault("quarantine", "")
        audit("storage.cleaned", uid=device.uid, label=device.label,
              moved=result["moved"], failed=result["failed"],
              quarantine=result["quarantine"], error=result["error"] or None,
              files=files, via="desktop")
        log.warning("CLEAN  %s: %d file(s) quarantined, %d failed", device.label,
                    result["moved"], result["failed"])
        return result

    def clean(self, device: UsbDevice, quarantine: Path,
              requested_by: int | None = None) -> dict:
        """Quarantine the shortcut worm off every infected partition.

        The drive has to be authorized for its block device to exist, the
        same bargain the read-only scan makes; the mount is still made in a
        private namespace, nosuid/nodev/noexec, so nothing on it can act here.
        """
        log.warning("CLEAN  %s on %s -- removing shortcut virus (requested by uid %s)",
                    device.label, device.devpath, requested_by)
        audit("storage.clean_requested", uid=device.uid, label=device.label,
              requested_by=requested_by)
        result: dict = {"device": device.to_dict(), "partitions": {}, "ok": False,
                        "moved": 0, "failed": 0, "error": ""}
        if self.authorizer is not None and not block_nodes(device):
            if not self.authorizer.authorize(device):
                result["error"] = "could not authorize the device for cleaning"
                return result
        nodes = self._wait_for_nodes(device)
        if not nodes:
            result["error"] = "no block device appeared"
            return result
        quarantine.mkdir(parents=True, exist_ok=True)
        for node in nodes:
            fstype = probe_filesystem(node)
            if fstype not in ALLOWED_FS:
                continue
            out = isolated_clean(node, fstype, quarantine, device,
                                 self.config.storage_scan_seconds * 2)
            result["partitions"][node.name] = out
            if isinstance(out, dict) and out.get("infected"):
                result["moved"] += len(out.get("moved", []))
                result["failed"] += len(out.get("failed", []))
        errors = [o.get("error") for o in result["partitions"].values()
                  if isinstance(o, dict) and o.get("error")]
        result["error"] = "; ".join(e for e in errors if e)
        result["ok"] = result["moved"] > 0 and result["failed"] == 0 and not errors
        quarantined = [o.get("quarantine") for o in result["partitions"].values()
                       if isinstance(o, dict) and o.get("quarantine")]
        result["quarantine"] = quarantined[0] if quarantined else ""
        audit("storage.cleaned", uid=device.uid, label=device.label,
              moved=result["moved"], failed=result["failed"],
              quarantine=result["quarantine"], error=result["error"] or None,
              files=[m["original"] for o in result["partitions"].values()
                     if isinstance(o, dict) for m in o.get("moved", [])])
        log.warning("CLEAN  %s: %d file(s) quarantined, %d failed%s", device.label,
                    result["moved"], result["failed"],
                    f" -- {result['error']}" if result["error"] else "")
        return result

    def inspect_async(self, device: UsbDevice) -> bool:
        import threading
        threading.Thread(target=self._run, args=(device,), daemon=True,
                         name=f"usbsanity-storage-{device.devpath}").start()
        return True

    def _run(self, device: UsbDevice) -> None:
        try:
            report = self.inspect(device)
        except Exception:
            log.exception("storage scan failed on %s -- failing closed",
                          device.label)
            if self.authorizer is not None:
                self.authorizer.deauthorize(device)
            return
        self.bus.publish(Topic.SANDBOX_STORAGE, report)

    def inspect(self, device: UsbDevice) -> StorageReport:
        report = StorageReport(device=device)
        device.state = DeviceState.SANDBOXED
        log.warning("STORAGE  %s [%s] on %s -- mounting read-only, in isolation",
                    device.label, device.vid_pid, device.devpath)
        audit("storage.started", uid=device.uid, label=device.label)

        started = time.monotonic()
        try:
            self._scan_partitions(device, report)
        finally:
            report.duration = time.monotonic() - started

        assess_storage(report)
        self._log(report)

        if report.verdict is Verdict.BLOCK and self.authorizer is not None:
            device.state = DeviceState.BLOCKED
            self.authorizer.deauthorize(device)
        return report

    def _scan_partitions(self, device: UsbDevice, report: StorageReport) -> None:
        if self.authorizer is not None and not block_nodes(device):
            # The kernel only creates the block device once usb-storage is
            # allowed to bind, so the drive must be authorized to be read --
            # the same bargain M4 makes, and the mount options plus the
            # namespace are what make it a safe one.
            if not self.authorizer.authorize(device):
                report.error = "could not authorize the device for inspection"
                return

        nodes = self._wait_for_nodes(device)
        if not nodes:
            report.error = (f"no block device appeared within "
                            f"{self.config.storage_wait_seconds:.0f}s")
            return

        for node in nodes:
            fstype = probe_filesystem(node)
            report.partitions.append(f"{node.name}:{fstype or 'unknown'}")
            if not fstype:
                report.findings.append(Finding(
                    id="fs.unreadable_partition",
                    title=f"{node.name} has no recognisable filesystem",
                    severity=Severity.LOW,
                    detail=("A partition the kernel cannot identify may be "
                            "empty, encrypted, or deliberately malformed."),
                    weight=10,
                ))
                continue
            if fstype not in ALLOWED_FS:
                report.findings.append(Finding(
                    id="fs.unexpected_filesystem",
                    title=f"{node.name} uses {fstype}, which was not mounted",
                    severity=Severity.MEDIUM,
                    detail=(f"{fstype} is not a filesystem removable media "
                            f"normally uses. It was refused rather than "
                            f"mounted, because every filesystem driver is "
                            f"kernel attack surface and this one has no "
                            f"business being here."),
                    weight=22,
                ))
                continue

            log.info("  scanning %s (%s)", node.name, fstype)
            outcome = isolated_scan(node, fstype,
                                    self.config.storage_scan_seconds)
            if isinstance(outcome, str):
                log.warning("  %s: %s", node.name, outcome)
                report.error = outcome
                continue
            report.mounted = True
            if outcome.infection:
                report.infections[node.name] = outcome.infection
            report.files_scanned += outcome.files_scanned
            report.truncated = report.truncated or outcome.truncated
            report.notable += outcome.notable
            report.findings += outcome.findings
            for ioc in outcome.iocs:
                if ioc not in report.iocs:
                    report.iocs.append(ioc)

    def _wait_for_nodes(self, device: UsbDevice) -> list[Path]:
        deadline = time.monotonic() + self.config.storage_wait_seconds
        while time.monotonic() < deadline:
            nodes = block_nodes(device)
            if nodes:
                return nodes
            time.sleep(NODE_POLL_INTERVAL)
        return []

    def _log(self, report: StorageReport) -> None:
        dev = report.device
        log.warning("STORAGE VERDICT %s  %s  score %d/100  "
                    "(%d file(s) on %s, %.1fs)",
                    report.verdict.value.upper(), dev.label, report.score,
                    report.files_scanned, ", ".join(report.partitions) or "-",
                    report.duration)
        for f in report.findings:
            log.warning("    [%-8s] +%-3d %s", str(f.severity).upper(),
                        f.weight, f.title)
        for ioc in report.iocs:
            log.warning("    ioc %-10s %s", ioc.kind, ioc.value)
        audit("storage.report", uid=dev.uid, label=dev.label,
              verdict=report.verdict.value, score=report.score,
              files=report.files_scanned, partitions=report.partitions,
              mounted=report.mounted, error=report.error,
              iocs=[i.value for i in report.iocs],
              findings=[f.id for f in report.findings],
              finding_detail=finding_records(report.findings))
