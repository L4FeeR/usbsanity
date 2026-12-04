"""M6 -- what is actually on the drive.

Deliberately pure: this walks a directory tree and reports what it finds.
It knows nothing about mounting, USB or root, which is what lets the whole
content analysis be tested against a directory in /tmp rather than requiring
a malicious flash drive and a kernel mount.

What it looks for is deception rather than malware. USBSanity is not an
antivirus and should not pretend to be one -- it has no signature database
and will never beat one. What it can do is notice that a file is lying about
itself: a `.pdf` whose first two bytes are `MZ`, a name with a right-to-left
override in it so `cod.exe` renders as `exe.doc`, an `autorun.inf` on a drive
that was just plugged in. Those are not heuristics about badness, they are
statements of fact about intent, and they are what a dropped USB stick is
actually built out of.

Script contents go through M5's intent rules, so a PowerShell file on a drive
is judged by exactly the same patterns as a PowerShell command typed by a
HID injector. The attack is the same attack; only the delivery differs.
"""

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ..core.models import Finding, Severity
from .decoder import intent_findings
from .deobfuscate import unwrap
from .intel import extract_iocs
from . import shortcuts as worm

# Walking an untrusted filesystem is unbounded work by definition -- it is
# the attacker who decides how many files there are. Every one of these is a
# refusal to be held up by a drive built to waste our time.
MAX_FILES = 20000
MAX_DEPTH = 12
MAX_READ_BYTES = 256 * 1024      # per file, for content inspection
MAX_TOTAL_READ = 32 * 1024 * 1024

# Extensions that execute. Separated by platform because an .exe on a drive
# plugged into Linux is inert, and the report should be able to say so.
WINDOWS_EXEC = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".msi",
                ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
                ".ps1", ".psm1", ".cpl", ".dll"}
UNIX_EXEC = {".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".elf", ".run"}
EXEC_EXT = WINDOWS_EXEC | UNIX_EXEC

# Extensions a person expects to be inert when double-clicked.
DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                ".txt", ".rtf", ".odt", ".jpg", ".jpeg", ".png", ".gif",
                ".mp4", ".mp3", ".csv", ".zip"}

TEXTLIKE_EXT = {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
                ".vbs", ".js", ".py", ".pl", ".rb", ".inf", ".ini", ".desktop",
                ".conf", ".txt", ".url", ".service", ".vbe", ".jse", ".wsf",
                ".hta"}

# File magic -> what the bytes really are.
MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "Windows executable"),
    (b"\x7fELF", "Linux executable"),
    (b"\xca\xfe\xba\xbe", "macOS executable"),
    (b"\xcf\xfa\xed\xfe", "macOS executable"),
    (b"#!", "script"),
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "zip archive"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
)
# Which magic values contradict which declared extensions.
EXECUTABLE_MAGIC = {"Windows executable", "Linux executable", "macOS executable"}

# Binary extensions that legitimately hold executable code without being
# "programs" a person runs: drivers, firmware, plugins, resources.
CODE_CONTAINER_EXT = {".sys", ".efi", ".mui", ".ocx", ".ax", ".drv", ".node",
                      ".pyd", ".so", ".tlb", ".mun", ".ime", ".acm", ".tsp",
                      ".fon", ".rll", ".xll", ".wll", ".bpl", ".vst", ".vst3",
                      ".aex", ".winmd", ".mod", ".ko", ".dylib", ".bundle", ".o",
                      ".a", ".lib", ".obj", ".pdb", ".msp", ".mst", ".cab"}

# Unicode that exists in a filename only to deceive the person reading it.
RTLO = "‮"          # right-to-left override: "cod.exe" renders "exe.doc"
BIDI_CONTROLS = "‪‫‬‭‮⁦⁧⁨⁩"
ZERO_WIDTH = "​‌‍﻿"

_AUTORUN_OPEN = re.compile(r"^\s*(open|shellexecute)\s*=", re.IGNORECASE | re.MULTILINE)
_DESKTOP_EXEC = re.compile(r"^\s*Exec\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)


@dataclass(slots=True)
class ScannedFile:
    """One file on the drive, as the scanner saw it."""

    path: str                # relative to the mount point
    size: int
    suffix: str
    hidden: bool = False
    executable_bit: bool = False
    magic: str = ""          # what the first bytes say it really is
    note: str = ""           # why it was interesting, if it was

    def to_dict(self) -> dict:
        return {"path": self.path, "size": self.size, "magic": self.magic,
                "hidden": self.hidden, "note": self.note}


@dataclass(slots=True)
class ScanResult:
    files_scanned: int = 0
    bytes_read: int = 0
    truncated: bool = False          # we hit a limit before finishing
    notable: list[ScannedFile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    iocs: list = field(default_factory=list)
    # What a shortcut-worm infection consists of, when there is one: see
    # `shortcuts.check_drive`. This is what `disinfect` cleans, and nothing else.
    infection: dict | None = None

    @property
    def score(self) -> int:
        return min(100, sum(f.weight for f in self.findings))

    def to_dict(self) -> dict:
        return {
            "infection": self.infection,
            "files_scanned": self.files_scanned,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
            "notable": [f.to_dict() for f in self.notable],
            "findings": [f.to_dict() for f in self.findings],
            "iocs": [i.to_dict() for i in self.iocs],
            "score": self.score,
        }


# -- helpers ----------------------------------------------------------------
def _read_head(path: Path, limit: int = MAX_READ_BYTES) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _identify(head: bytes) -> str:
    for signature, name in MAGIC:
        if head.startswith(signature):
            return name
    return ""


def _display_name(name: str) -> str:
    """What the filename looks like once the bidi controls have done their job."""
    return "".join(c for c in name if c not in BIDI_CONTROLS)


def _visible_suffix(name: str) -> str:
    """The extension a *user* sees, after a right-to-left override is applied.

    `invoice\\u202efdp.exe` is stored with suffix `.exe` but displays as
    `invoicexe.pdf`. Comparing the two is how the lie is detected.
    """
    if RTLO not in name:
        return Path(name).suffix.lower()
    before, _, after = name.partition(RTLO)
    return Path(before + after[::-1]).suffix.lower()


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8", "utf-16-le", "latin-1"):
        try:
            text = data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        if text.count("\x00") < len(text) // 4:
            return text
    return ""


# -- the individual checks --------------------------------------------------
def _check_name(entry: ScannedFile, name: str) -> list[Finding]:
    out: list[Finding] = []

    if RTLO in name:
        out.append(Finding(
            id="fs.rtlo_filename",
            title="Filename uses a right-to-left override to disguise its type",
            severity=Severity.CRITICAL,
            detail=(f"{name!r} is stored as a {entry.suffix} file but renders "
                    f"to the user as {_display_name(name)[::-1]!r}. There is no "
                    f"legitimate reason to put a bidi control in a filename on "
                    f"a removable drive; it exists to make an executable look "
                    f"like a document."),
            weight=45, attack=["T1036.002"],
        ))
    elif any(c in name for c in ZERO_WIDTH):
        out.append(Finding(
            id="fs.invisible_characters",
            title="Filename contains invisible characters",
            severity=Severity.MEDIUM,
            detail=f"{name!r} contains zero-width characters, which hide what "
                   f"the file really is or impersonate another name.",
            weight=20, attack=["T1036"],
        ))

    # Double extension: the first extension is what the user reads.
    stem = Path(_display_name(name)).stem
    inner = Path(stem).suffix.lower()
    if inner in DOCUMENT_EXT and entry.suffix in EXEC_EXT:
        out.append(Finding(
            id="fs.double_extension",
            title=f"Executable disguised as a document: {name}",
            severity=Severity.HIGH,
            detail=(f"Named {inner} but is actually {entry.suffix}. Windows "
                    f"hides known extensions by default, so this displays as "
                    f"an ordinary {inner} file."),
            weight=35, attack=["T1036.007"],
        ))
    return out


def _check_magic(entry: ScannedFile, name: str) -> list[Finding]:
    """Does the content agree with the name?"""
    if not entry.magic or not entry.suffix:
        return []
    if entry.magic in EXECUTABLE_MAGIC and entry.suffix in DOCUMENT_EXT:
        return [Finding(
            id="fs.content_type_mismatch",
            title=f"{name} is a {entry.magic}, not a {entry.suffix} file",
            severity=Severity.CRITICAL,
            detail=(f"The name says {entry.suffix}; the first bytes say "
                    f"{entry.magic}. The file is lying about what it is, which "
                    f"is not something that happens by accident."),
            weight=45, attack=["T1036.008"],
        )]
    # A Windows program named like data -- `u641590.dat` -- is a payload kept
    # where nobody would double-click it, for a script to load later.
    if (entry.magic == "Windows executable" and entry.suffix not in EXEC_EXT
            and entry.suffix not in CODE_CONTAINER_EXT):
        shown = entry.suffix or "an extensionless file"
        return [Finding(
            id="fs.disguised_executable",
            title=f"{name} is a Windows executable posing as {shown}",
            severity=Severity.HIGH,
            detail=(f"The first bytes are a PE header but the name says "
                    f"{shown}. Malware keeps its payload under a data "
                    f"extension so it is never run by accident and never "
                    f"scanned as a program, then loads it from a script."),
            weight=30, attack=["T1036.008"],
        )]
    return []


def _check_autorun(name: str, text: str) -> list[Finding]:
    if name.lower() != "autorun.inf":
        return []
    match = _AUTORUN_OPEN.search(text)
    target = match.group(0).strip() if match else ""
    return [Finding(
        id="fs.autorun",
        title="Drive carries an autorun.inf",
        severity=Severity.HIGH if target else Severity.MEDIUM,
        detail=("autorun.inf tells Windows what to run when the drive is "
                "inserted. Modern Windows ignores it for USB drives, but it "
                "remains the signature of a drive built to infect, and it "
                "still works on older systems and some third-party tools."
                + (f" It names: {target}" if target else "")),
        weight=30 if target else 18, attack=["T1091"],
    )]


def _check_desktop_entry(name: str, text: str) -> list[Finding]:
    if not name.lower().endswith(".desktop"):
        return []
    match = _DESKTOP_EXEC.search(text)
    if match is None:
        return []
    command = match.group(1).strip()
    return [Finding(
        id="fs.desktop_autostart",
        title=f"Linux launcher that runs a command: {name}",
        severity=Severity.HIGH,
        detail=(f"A .desktop file on removable media executes {command!r} when "
                f"opened, while displaying whatever name and icon it chooses. "
                f"It is the Linux equivalent of a disguised shortcut."),
        weight=32, attack=["T1204.002"],
    )]


def _check_contents(name: str, text: str) -> tuple[list[Finding], list]:
    """Run M5's intent rules over a script's text.

    The same patterns that judge a typed payload. A `curl | bash` is the same
    attack whether a device types it or a file on the drive contains it, and
    maintaining two sets of rules that disagree would be worse than useless.
    """
    if not text.strip():
        return [], []

    layers = unwrap(text)
    decoded = [layer.decoded for layer in layers]
    findings: list[Finding] = []
    seen: set[str] = set()

    for finding in intent_findings(text):
        seen.add(finding.id)
        finding.id = f"fs.{finding.id.removeprefix('hid.')}"
        finding.title = f"{finding.title} (in {name})"
        findings.append(finding)

    for layer in layers:
        for finding in intent_findings(layer.decoded):
            if finding.id in seen:
                continue
            seen.add(finding.id)
            finding.id = f"fs.{finding.id.removeprefix('hid.')}"
            finding.title = f"{finding.title} (hidden in {name})"
            finding.detail = (f"Concealed inside a {layer.method} layer. "
                              + finding.detail)
            findings.append(finding)

    return findings, extract_iocs(text, *decoded)


# -- the walk ---------------------------------------------------------------
def scan_tree(root: str | Path, *, max_files: int = MAX_FILES,
              max_total_read: int = MAX_TOTAL_READ, label: str = "") -> ScanResult:
    """Walk a mounted filesystem and report what is on it.

    Never follows symlinks: a link to `/etc` on an attacker's filesystem
    would otherwise walk us straight out of the mount point and have us scan
    the host.
    """
    root = Path(root)
    result = ScanResult()
    seen_ids: set[str] = set()
    executables: list[str] = []
    documents = 0
    # The shortcut worm is a property of the drive, not of one file: a
    # shortcut is only a disguise relative to the folder beside it.
    view = worm.DriveView(label=label)
    lnk_entries: dict[str, ScannedFile] = {}

    def add(findings: list[Finding]) -> None:
        for finding in findings:
            # One finding per kind: a drive with forty disguised executables
            # is one problem reported once, not forty.
            if finding.id in seen_ids:
                continue
            seen_ids.add(finding.id)
            result.findings.append(finding)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        if len(rel_dir.parts) >= MAX_DEPTH:
            dirnames.clear()
            result.truncated = True
            continue
        rel = "" if str(rel_dir) == "." else rel_dir.as_posix()
        view.dirs[rel] = list(dirnames)
        view.files[rel] = [n for n in filenames]
        if rel == "":
            for d in dirnames:
                attrs = worm.fat_attributes(str(Path(dirpath) / d))
                if attrs is not None and attrs & worm.ATTR_HIDDEN \
                        and attrs & worm.ATTR_SYSTEM:
                    view.hidden_dirs.append(d)
        for name in filenames:
            if result.files_scanned >= max_files:
                result.truncated = True
                break
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            try:
                st = full.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            result.files_scanned += 1
            entry = ScannedFile(
                path=str(full.relative_to(root)),
                size=st.st_size,
                suffix=Path(_display_name(name)).suffix.lower(),
                hidden=name.startswith("."),
                executable_bit=bool(st.st_mode & stat.S_IXUSR),
            )

            findings = _check_name(entry, name)

            head = b""
            if result.bytes_read < max_total_read:
                head = _read_head(full)
                result.bytes_read += len(head)
            entry.magic = _identify(head)
            findings += _check_magic(entry, name)
            if any(f.id == "fs.disguised_executable" for f in findings):
                view.disguised_exec.append(entry.path)

            if entry.suffix == ".lnk":
                info = worm.parse_lnk(head)
                if info is not None:
                    view.shortcuts.append((entry.path, info))
                    lnk_entries[entry.path] = entry
                    entry.magic = "shortcut"
                    entry.note = f"runs: {info.command[:120]}"
                    # What the shortcut runs is a command line: judge it
                    # with the same rules as a script or a typed payload.
                    content_findings, iocs = _check_contents(name, info.command)
                    findings += content_findings
                    for ioc in iocs:
                        if ioc not in result.iocs:
                            result.iocs.append(ioc)

            if name.lower() == "autorun.inf":
                view.autorun.append(entry.path)
            if entry.suffix in TEXTLIKE_EXT or name.lower() == "autorun.inf":
                text = _decode_text(head)
                findings += _check_autorun(name, text)
                findings += _check_desktop_entry(name, text)
                content_findings, iocs = _check_contents(name, text)
                findings += content_findings
                for ioc in iocs:
                    if ioc not in result.iocs:
                        result.iocs.append(ioc)
                if entry.suffix in worm.SCRIPT_EXT:
                    view.scripts.append((entry.path, text))
                    findings += worm.check_script(entry.path, text)

            if entry.suffix in EXEC_EXT or entry.magic in EXECUTABLE_MAGIC:
                executables.append(entry.path)
            elif entry.suffix in DOCUMENT_EXT:
                documents += 1

            if findings:
                entry.note = findings[0].title
            if findings or entry.magic in EXECUTABLE_MAGIC or entry.path in lnk_entries:
                result.notable.append(entry)
            add(findings)
        if result.files_scanned >= max_files:
            break

    for path, info in view.shortcuts:
        found = worm.check_shortcut(path, info, view)
        if found:
            lnk_entries[path].note = found[0].title
        add(found)
    add(worm.check_drive(view, result.findings))
    result.infection = view.infection

    add(_check_shape(executables, documents, result.files_scanned))
    result.findings.sort(key=lambda f: (f.severity, f.weight), reverse=True)
    return result


def _check_shape(executables: list[str], documents: int, total: int) -> list[Finding]:
    """What the drive looks like as a whole, rather than file by file.

    A drive is a context, not just a bag of files. One executable sitting
    alone on an otherwise empty stick is the shape of a drop, whatever the
    file turns out to contain.
    """
    out: list[Finding] = []
    if not executables:
        return out

    if total <= 3 and documents == 0:
        out.append(Finding(
            id="fs.lone_executable",
            title="Drive contains little but an executable",
            severity=Severity.HIGH,
            detail=(f"{total} file(s) on the drive, {len(executables)} of them "
                    f"executable and no documents: {', '.join(executables[:3])}. "
                    f"This is the shape of a drive left in a car park, not one "
                    f"someone has been using."),
            weight=30, attack=["T1091"],
        ))
    elif len(executables) and documents:
        out.append(Finding(
            id="fs.executable_present",
            title=f"Drive carries {len(executables)} executable file(s)",
            severity=Severity.LOW,
            detail=("Executables on removable media are common and often "
                    "legitimate; this is noted rather than judged: "
                    + ", ".join(executables[:5])),
            weight=8,
        ))
    return out
