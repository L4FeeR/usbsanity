"""Remove a USB shortcut worm from a drive, without losing anything.

Works on a mounted drive and acts only on what the scan pinned down as the
infection (`ScanResult.infection`): the launcher shortcuts, the generated-name
files in the stash, payloads disguised as data, an autorun.inf. The user's own
files are never touched -- not moved, not opened, not "cleaned".

Nothing is deleted outright. Every file is copied into a quarantine folder,
hashed, verified, and recorded in a manifest *before* the original is
removed, so a mistake is a copy away from undone and the sample is kept as
evidence. The quarantined copies are mode 0400 with a `.quarantine` suffix:
nothing double-clicks them by accident, on any OS.

On FAT the hidden + system attributes the worm set are cleared, which is what
`attrib -h -s -r /s /d` does on Windows. exFAT and NTFS do not expose DOS
attributes on Linux, so there the report says to run attrib once on Windows --
which is safe to do once the launcher and stash are gone.

Split in two like the scanner: `plan_clean` decides (pure, testable), and
`apply_clean` acts. The daemon runs `apply_clean` inside the same throwaway
mount namespace the scan uses; the CLI runs it on a drive you have mounted.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..core.config import STATE_DIR
from . import shortcuts as worm

FAT_IOCTL_SET_ATTRIBUTES = 0x40047211     # _IOW('r', 0x11, __u32)
ATTR_READONLY = 0x01
CLEAR_ATTRS = worm.ATTR_HIDDEN | worm.ATTR_SYSTEM | ATTR_READONLY
QUARANTINE_SUFFIX = ".quarantine"
MAX_UNHIDE = 50000                        # an attacker chooses how many entries


def default_quarantine_dir() -> Path:
    """Root keeps evidence with the daemon's state; a user keeps it at home."""
    if os.geteuid() == 0:
        return STATE_DIR / "quarantine"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "usbsanity" / "quarantine"


@dataclass(slots=True)
class CleanItem:
    path: str               # relative to the drive root
    reason: str


@dataclass(slots=True)
class CleanPlan:
    quarantine: list[CleanItem] = field(default_factory=list)
    remove_dirs: list[str] = field(default_factory=list)   # stash dirs, if left empty
    unhide: bool = True                                   # clear FAT attributes
    keep: list[str] = field(default_factory=list)          # the user's files: told, not touched
    label: str = ""

    @property
    def empty(self) -> bool:
        return not self.quarantine

    def to_dict(self) -> dict:
        return {"quarantine": [{"path": i.path, "reason": i.reason} for i in self.quarantine],
                "remove_dirs": self.remove_dirs, "keep": self.keep, "label": self.label}


@dataclass(slots=True)
class CleanOutcome:
    moved: list[dict] = field(default_factory=list)       # manifest entries
    failed: list[dict] = field(default_factory=list)      # {"path", "error"}
    removed_dirs: list[str] = field(default_factory=list)
    unhidden: int = 0
    unhide_supported: bool = False
    quarantine: str = ""
    manifest: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.moved) and not self.failed

    def to_dict(self) -> dict:
        return {"ok": self.ok, "moved": self.moved, "failed": self.failed,
                "removed_dirs": self.removed_dirs, "unhidden": self.unhidden,
                "unhide_supported": self.unhide_supported,
                "quarantine": self.quarantine, "manifest": self.manifest}


def plan_clean(root: str | Path, infection: dict | None) -> CleanPlan:
    """What cleaning this drive would do. Reads directory listings, nothing else."""
    root = Path(root)
    plan = CleanPlan(label=(infection or {}).get("label", ""))
    if not infection:
        return plan
    seen: set[str] = set()

    def take(rel: str, reason: str) -> None:
        if rel and rel not in seen:
            seen.add(rel)
            plan.quarantine.append(CleanItem(rel, reason))

    for rel in infection.get("launchers", []):
        take(rel, "launcher shortcut")
    for rel in infection.get("autorun", []):
        take(rel, "autorun.inf")
    for stash in infection.get("stashes", []):
        d = root / stash if stash else root
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            # Only the generated names. A stash that happens to be the root,
            # or a folder the user also uses, keeps everything else in it.
            if worm.RANDOM_NAME.match(name):
                take(f"{stash}/{name}" if stash else name, "worm stash file")
        if stash:
            plan.remove_dirs.append(stash)
    for rel in infection.get("payloads", []):
        take(rel, "payload disguised as data")
    plan.keep = list(infection.get("decoys") or infection.get("hidden_dirs") or [])
    return plan


def _inside(root_real: str, full: Path) -> bool:
    try:
        real = os.path.realpath(full)
    except OSError:
        return False
    return real == root_real or real.startswith(root_real + os.sep)


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._")[:40] or "drive"


def _copy_verified(src: Path, dst: Path) -> tuple[str, int]:
    """Copy without following symlinks; return (sha256, size) of what landed."""
    fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    h = hashlib.sha256()
    size = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fin, open(dst, "xb") as fout:
            while chunk := fin.read(1 << 20):
                h.update(chunk)
                fout.write(chunk)
                size += len(chunk)
    finally:
        os.close(fd)
    os.chmod(dst, 0o400)
    # Read it back: the original is deleted on the strength of this copy.
    check = hashlib.sha256(dst.read_bytes()).hexdigest()
    if check != h.hexdigest():
        raise OSError("quarantine copy does not match the original")
    return h.hexdigest(), size


def _set_fat_attrs(path: str, attrs: int) -> bool:
    import fcntl
    import struct
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
    try:
        fcntl.ioctl(fd, FAT_IOCTL_SET_ATTRIBUTES, struct.pack("<I", attrs))
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def unhide_tree(root: str | Path) -> tuple[int, bool]:
    """Clear hidden/system/read-only on everything the worm could have hidden.

    Returns (entries changed, whether the filesystem supports it at all).
    Leaves the folders Windows itself hides (System Volume Information...).
    """
    root = Path(root)
    if worm.fat_attributes(str(root)) is None:
        return 0, False
    changed = visited = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d.lower() not in worm.SYSTEM_DIRS]
        for name in dirnames + filenames:
            visited += 1
            if visited > MAX_UNHIDE:
                return changed, True
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            attrs = worm.fat_attributes(full)
            if attrs is not None and attrs & CLEAR_ATTRS:
                if _set_fat_attrs(full, attrs & ~CLEAR_ATTRS):
                    changed += 1
    return changed, True


def apply_clean(root: str | Path, plan: CleanPlan, quarantine_root: str | Path,
                *, device: dict | None = None) -> CleanOutcome:
    """Quarantine the plan's files, then remove them from the drive.

    Copy-verify-record everything first; delete only once the manifest is on
    disk. A failure on one file leaves that file where it was and is
    reported -- the rest still go.
    """
    root = Path(root)
    root_real = os.path.realpath(root)
    out = CleanOutcome()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    qdir = Path(quarantine_root) / f"{stamp}-{_safe_name(plan.label)}"
    n = 1
    while qdir.exists():                   # two cleans in the same second
        n += 1
        qdir = Path(quarantine_root) / f"{stamp}-{_safe_name(plan.label)}-{n}"
    qdir.mkdir(parents=True, mode=0o700)
    out.quarantine = str(qdir)

    to_delete: list[Path] = []
    for item in plan.quarantine:
        full = root / item.path
        rel = Path(item.path)
        if rel.is_absolute() or ".." in rel.parts or not _inside(root_real, full):
            out.failed.append({"path": item.path, "error": "outside the drive"})
            continue
        if full.is_symlink():
            out.failed.append({"path": item.path, "error": "is a symlink; left alone"})
            continue
        try:
            stored = qdir / "files" / (item.path + QUARANTINE_SUFFIX)
            sha, size = _copy_verified(full, stored)
        except OSError as exc:
            out.failed.append({"path": item.path, "error": str(exc)})
            continue
        out.moved.append({"original": item.path, "stored": str(stored.relative_to(qdir)),
                          "sha256": sha, "size": size, "reason": item.reason})
        to_delete.append(full)

    manifest = {
        "tool": "usbsanity", "kind": "shortcut-worm quarantine",
        "time": time.time(), "drive_label": plan.label, "device": device,
        "drive_root": str(root), "kept": plan.keep, "files": out.moved,
        "failed": out.failed,
        "note": ("Windows malware removed from a USB drive. Files are stored "
                 "byte-for-byte with a .quarantine suffix, read-only. Do not "
                 "rename and run them."),
    }
    mpath = qdir / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, default=str))
    os.chmod(mpath, 0o400)
    out.manifest = str(mpath)

    for full in to_delete:
        try:
            full.unlink()
        except OSError as exc:
            rel = str(full.relative_to(root))
            out.failed.append({"path": rel, "error": f"copied but not deleted: {exc}"})
    for d in plan.remove_dirs:
        try:
            (root / d).rmdir()            # only if the stash is now empty
            out.removed_dirs.append(d)
        except OSError:
            pass

    if plan.unhide:
        out.unhidden, out.unhide_supported = unhide_tree(root)
    try:
        os.sync()
    except AttributeError:                # pragma: no cover - non-POSIX
        pass
    return out
