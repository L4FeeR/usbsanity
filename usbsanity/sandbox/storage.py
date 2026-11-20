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
"""

import json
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
