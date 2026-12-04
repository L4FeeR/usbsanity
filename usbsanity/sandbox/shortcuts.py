"""The USB shortcut virus: recognise it on a drive, before anyone opens it.

How the worm works, and so what there is to find:

1. It moves everything on the drive into a folder and hides it (FAT/exFAT
   hidden + system attributes), often naming that folder after the drive or
   reusing one already there.
2. It drops a `.lnk` shortcut in the root with the *same name* and a folder
   icon. On Windows, with hidden files hidden, the drive looks unchanged:
   one folder, the user's name for it.
3. The shortcut does not point at the folder. It runs an interpreter --
   `wscript`, `cmd`, `rundll32` -- on a script in a stash directory of
   randomly named files (`u953724.vbs`, `u321506.bat`, `u641590.dat`).
4. The script opens the real folder in Explorer, so the click "worked", and
   meanwhile installs the payload -- here, a DLL disguised as `.dat`, copied
   into System32 and run with rundll32 after adding Defender exclusions --
   which then infects every drive plugged in afterwards.

Every step leaves something a scanner can state as fact, without a
signature: a shortcut whose target is a script host, named after a folder
next to it; files whose names are a letter and six digits; a "data" file that
is a PE executable; a script that copies into System32 and opens a decoy.
Each is reported on its own, and when they appear together the drive gets a
single headline finding that says what it is and where the user's files went.

This module is pure -- bytes and file lists in, findings out -- like the rest
of the scanner. The LNK parser is written against [MS-SHLLINK] and treats
every offset as hostile: a malformed shortcut yields None, never an exception.
"""

from __future__ import annotations

import ntpath
import posixpath
import re
import struct
from dataclasses import dataclass, field

from ..core.models import Finding, Severity

# -- the LNK format (MS-SHLLINK) ---------------------------------------------
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
HEADER_SIZE = 0x4C

F_HAS_IDLIST = 0x01
F_HAS_LINKINFO = 0x02
F_HAS_NAME = 0x04
F_HAS_RELPATH = 0x08
F_HAS_WORKDIR = 0x10
F_HAS_ARGS = 0x20
F_HAS_ICON = 0x40
F_UNICODE = 0x80
F_HAS_EXP_STRING = 0x200

SIG_ENV_BLOCK = 0xA0000001        # EnvironmentVariableDataBlock
SIG_ICON_ENV_BLOCK = 0xA0000007   # IconEnvironmentDataBlock

SW_SHOWMINNOACTIVE = 7


@dataclass(slots=True)
class LnkInfo:
    """What a shortcut actually does, as opposed to what its icon says."""

    target: str = ""              # the program it starts
    arguments: str = ""
    working_dir: str = ""
    relative_path: str = ""
    description: str = ""
    icon_location: str = ""
    icon_index: int = 0
    show_command: int = 1
    flags: int = 0

    @property
    def program(self) -> str:
        """Basename of the target, lower-cased: `wscript.exe`."""
        path = self.target or self.relative_path
        return ntpath.basename(path.replace("/", "\\")).lower()

    @property
    def command(self) -> str:
        """Target and arguments, whitespace-collapsed, for display and rules."""
        return " ".join(f"{self.target or self.relative_path} {self.arguments}".split())

    def to_dict(self) -> dict:
        return {"target": self.target, "arguments": self.arguments.strip(),
                "working_dir": self.working_dir, "icon": self.icon_location,
                "icon_index": self.icon_index, "show_command": self.show_command}


class _Reader:
    """Bounds-checked little-endian reads over attacker-supplied bytes."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def u16(self, off: int) -> int:
        if off < 0 or off + 2 > len(self.data):
            raise ValueError("short read")
        return struct.unpack_from("<H", self.data, off)[0]

    def u32(self, off: int) -> int:
        if off < 0 or off + 4 > len(self.data):
            raise ValueError("short read")
        return struct.unpack_from("<I", self.data, off)[0]

    def i32(self, off: int) -> int:
        if off < 0 or off + 4 > len(self.data):
            raise ValueError("short read")
        return struct.unpack_from("<i", self.data, off)[0]

    def cstr(self, off: int, limit: int = 1024) -> str:
        if off < 0 or off >= len(self.data):
            return ""
        end = self.data.find(b"\x00", off, off + limit)
        raw = self.data[off:end if end != -1 else min(len(self.data), off + limit)]
        return raw.decode("cp1252", errors="replace")

    def wstr(self, off: int, limit: int = 1024) -> str:
        if off < 0 or off >= len(self.data):
            return ""
        out = []
        for i in range(off, min(len(self.data) - 1, off + 2 * limit), 2):
            ch = self.data[i:i + 2]
            if ch == b"\x00\x00":
                break
            out.append(ch)
        return b"".join(out).decode("utf-16-le", errors="replace")


def _idlist_path(r: _Reader, start: int, end: int) -> str:
    """Best-effort path from the shell item list: drive + file entries."""
    parts: list[str] = []
    off = start
    while off + 2 <= end:
        size = r.u16(off)
        if size == 0:
            break
        if size < 3 or off + size > end:
            break
        kind = r.data[off + 2]
        if kind & 0x70 == 0x20:                    # volume: "C:\"
            parts.append(r.cstr(off + 3, 4).rstrip("\\"))
        elif kind & 0x70 == 0x30 and size > 14:    # file or folder entry
            name = (r.wstr(off + 14, 260) if kind & 0x04
                    else r.cstr(off + 14, min(260, size - 14)))
            if name:
                parts.append(name)
        off += size
    return "\\".join(p for p in parts if p)


def parse_lnk(data: bytes) -> LnkInfo | None:
    """Parse a Windows shortcut. None if it is not one, or is malformed."""
    if len(data) < HEADER_SIZE or data[4:20] != LNK_CLSID:
        return None
    r = _Reader(data)
    try:
        if r.u32(0) != HEADER_SIZE:
            return None
        flags = r.u32(0x14)
        info = LnkInfo(flags=flags, icon_index=r.i32(0x38), show_command=r.u32(0x3C))
        off = HEADER_SIZE

        if flags & F_HAS_IDLIST:
            size = r.u16(off)
            info.target = _idlist_path(r, off + 2, min(len(data), off + 2 + size))
            off += 2 + size

        if flags & F_HAS_LINKINFO:
            li_size = r.u32(off)
            if li_size < 0x1C or off + li_size > len(data):
                return None
            hdr = r.u32(off + 4)
            li_flags = r.u32(off + 8)
            if li_flags & 0x1:                     # VolumeIDAndLocalBasePath
                base = ""
                if hdr >= 0x24:
                    base = r.wstr(off + r.u32(off + 0x1C), 260)
                if not base:
                    base = r.cstr(off + r.u32(off + 0x10), 260)
                suffix = r.cstr(off + r.u32(off + 0x18), 260)
                path = base + suffix if suffix and not base.endswith(suffix) else base
                if path:
                    info.target = path
            off += li_size

        unicode = bool(flags & F_UNICODE)
        for flag, attr in ((F_HAS_NAME, "description"), (F_HAS_RELPATH, "relative_path"),
                           (F_HAS_WORKDIR, "working_dir"), (F_HAS_ARGS, "arguments"),
                           (F_HAS_ICON, "icon_location")):
            if not flags & flag:
                continue
            count = r.u16(off)
            off += 2
            nbytes = count * (2 if unicode else 1)
            if off + nbytes > len(data):
                return None
            raw = data[off:off + nbytes]
            setattr(info, attr, raw.decode("utf-16-le" if unicode else "cp1252",
                                           errors="replace"))
            off += nbytes

        # ExtraData: environment-variable targets (`%windir%\system32\cmd.exe`)
        # are how many worm shortcuts name their interpreter.
        for _ in range(64):
            if off + 8 > len(data):
                break
            size = r.u32(off)
            if size < 8:
                break
            sig = r.u32(off + 4)
            if sig in (SIG_ENV_BLOCK, SIG_ICON_ENV_BLOCK) and size >= 788:
                value = r.wstr(off + 268, 260) or r.cstr(off + 8, 260)
                if sig == SIG_ENV_BLOCK and value and not info.target:
                    info.target = value
                elif sig == SIG_ICON_ENV_BLOCK and value and not info.icon_location:
                    info.icon_location = value
            off += size
    except ValueError:
        return None
    return info


def build_lnk(target: str, arguments: str = "", icon: str = "", icon_index: int = 0,
              show_command: int = 1, working_dir: str = "") -> bytes:
    """A minimal valid shortcut, for the sample drive and the tests.

    Header + LinkInfo (local base path) + Unicode StringData. Enough for
    Windows to run it, and exactly the shape of a worm-made shortcut.
    """
    flags = F_HAS_LINKINFO | F_UNICODE
    strings = b""
    for flag, value in ((F_HAS_WORKDIR, working_dir), (F_HAS_ARGS, arguments),
                        (F_HAS_ICON, icon)):
        if value:
            flags |= flag
            strings += struct.pack("<H", len(value)) + value.encode("utf-16-le")
    header = struct.pack("<I16sII", HEADER_SIZE, LNK_CLSID, flags, 0x20)
    header += b"\x00" * 24 + struct.pack("<IiIHHII", 0, icon_index, show_command,
                                         0, 0, 0, 0)
    assert len(header) == HEADER_SIZE
    base = target.encode("cp1252") + b"\x00"
    vol = struct.pack("<IIII", 16, 3, 0, 16) + b"\x00"          # fixed disk, no label
    li_hdr = 0x1C
    vol_off = li_hdr
    base_off = vol_off + len(vol)
    suffix_off = base_off + len(base)
    li_size = suffix_off + 1
    linkinfo = struct.pack("<IIIIIII", li_size, li_hdr, 1, vol_off, base_off, 0,
                           suffix_off) + vol + base + b"\x00"
    return header + linkinfo + strings + struct.pack("<I", 0)


# -- what makes a shortcut hostile ---------------------------------------------
# Programs that turn a shortcut into code execution. explorer.exe is not here:
# a shortcut that opens a folder in Explorer is what a shortcut is for.
INTERPRETERS = {
    "cmd.exe", "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe", "forfiles.exe",
    "bitsadmin.exe", "certutil.exe", "msiexec.exe", "schtasks.exe", "wmic.exe",
}
# shell32.dll / imageres.dll icon indices that draw a folder or a drive.
FOLDER_ICONS = {"shell32.dll": {3, 4, 7, 8, 79}, "imageres.dll": {3, 4, 30, 31}}

SCRIPT_EXT = {".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd",
              ".ps1", ".hta"}
PAYLOAD_EXT = SCRIPT_EXT | {".dll", ".dat", ".bin", ".exe", ".scr", ".tmp"}
_FILE_REF = re.compile(r"[\w~$.\-]+\.(?:%s)\b" % "|".join(
    sorted(e.lstrip(".") for e in PAYLOAD_EXT)), re.I)

# `u953724.vbs`: one to three letters then five or more digits. Generated,
# not chosen; nobody names their own files like this, several at a time.
RANDOM_NAME = re.compile(r"^[a-z]{1,3}\d{5,9}\.[a-z0-9]{2,4}$", re.I)

# Directories Windows itself keeps hidden on removable media.
SYSTEM_DIRS = {"system volume information", "$recycle.bin", "recycler", "recycled",
               "found.000", ".trash-1000", ".spotlight-v100", ".fseventsd"}

_INSTALL_SYS = re.compile(
    r"\b(?:copy|xcopy|move|robocopy|copy-item|move-item)\b[^\n]{0,200}"
    r"\\(?:system32|syswow64)\\", re.I)
_RUNDLL = re.compile(r"\brundll32(?:\.exe)?\b[^\n]{0,200}\.(?:dll|dat|bin|tmp)\b\s*,", re.I)
_REGSVR = re.compile(r"\bregsvr32(?:\.exe)?\b[^\n]{0,40}/s\b", re.I)
_DEFENDER = re.compile(r"add-mppreference\b[^\n]{0,80}-exclusion(?:path|process)", re.I)
_SELF_DIR = re.compile(r"%~dp0|scriptfullname|getparentfoldername|\$psscriptroot|"
                       r"split-path[^\n]{0,40}myinvocation", re.I)
_DECOY = re.compile(r"\bexplorer(?:\.exe)?\s+\"?([^\"&|\r\n]+?)\"?\s*(?:$|&|\r|\n)",
                    re.I | re.M)


@dataclass(slots=True)
class DriveView:
    """What the walk saw, gathered for the drive-level rules."""

    label: str = ""
    files: dict[str, list[str]] = field(default_factory=dict)   # dir -> names
    dirs: dict[str, list[str]] = field(default_factory=dict)    # dir -> subdirs
    shortcuts: list[tuple[str, LnkInfo]] = field(default_factory=list)
    scripts: list[tuple[str, str]] = field(default_factory=list)  # (path, text)
    hidden_dirs: list[str] = field(default_factory=list)       # FAT hidden+system
    disguised_exec: list[str] = field(default_factory=list)
    autorun: list[str] = field(default_factory=list)
    virus_lnks: list[str] = field(default_factory=list)        # set by check_shortcut
    # Set by check_drive when the headline fires: exactly which files make up
    # the infection, for `disinfect` to act on. Plain data, so it survives the
    # trip out of the scan worker as JSON.
    infection: dict | None = None

    def all_names(self) -> set[str]:
        return {n.lower() for names in self.files.values() for n in names}


def _norm(rel: str) -> str | None:
    """Drive-relative path, or None if it climbs out of the drive."""
    rel = posixpath.normpath(rel.replace("\\", "/"))
    if rel == ".":
        return ""
    if rel.startswith("/") or rel == ".." or rel.startswith("../"):
        return None
    return rel


def _decoy_target(script_path: str, text: str) -> str | None:
    """The folder a worm script opens in Explorer, relative to the drive."""
    m = _DECOY.search(text)
    if not m:
        return None
    raw = m.group(1).strip().strip('"')
    here = posixpath.dirname(script_path)
    raw = re.sub(r"%~dp0|\"\s*&\s*pp\s*&\s*\"", "", raw, flags=re.I)
    if re.match(r"^[a-z]:\\", raw, re.I) or raw.startswith("\\\\"):
        return None                                  # a host path, not the drive
    return _norm(posixpath.join(here, raw.replace("\\", "/"))) or None


def check_shortcut(path: str, info: LnkInfo, view: DriveView) -> list[Finding]:
    """Judge one shortcut in the context of the drive it is on."""
    name = posixpath.basename(path)
    stem = name[:-4] if name.lower().endswith(".lnk") else name
    parent = posixpath.dirname(path)
    siblings = {d.lower() for d in view.dirs.get(parent, [])}
    on_drive = view.all_names()
    out: list[Finding] = []

    program = info.program
    interp = program in INTERPRETERS
    icon_file = ntpath.basename(info.icon_location.replace("/", "\\")).lower()
    folder_icon = info.icon_index in FOLDER_ICONS.get(icon_file, set())
    named_like = stem.lower() in siblings or (view.label and stem.lower() == view.label.lower())
    refs = {m.group(0).lower() for m in _FILE_REF.finditer(info.arguments)}
    refs_on_drive = sorted(r for r in refs if ntpath.basename(r) in on_drive)

    disguise = ("folder " + repr(stem) if stem.lower() in siblings
                else "the drive" if named_like else "a folder" if folder_icon else "")

    if interp and (disguise or refs_on_drive):
        view.virus_lnks.append(path)
        what = (f"runs {program} on {', '.join(refs_on_drive)}, carried on this drive"
                if refs_on_drive else f"runs {program}")
        out.append(Finding(
            id="fs.shortcut_virus_lnk",
            title=f"Shortcut virus: {name} poses as {disguise or 'a file'} and {what}",
            severity=Severity.CRITICAL,
            detail=(f"Double-clicking {name!r} does not open a folder: it executes "
                    f"`{info.command[:300]}`. "
                    + (f"It is named after {disguise} beside it, so with hidden "
                       f"files hidden it is the only thing the user sees by that "
                       f"name. " if disguise.startswith("folder") else "")
                    + ("Its icon is a folder icon. " if folder_icon else "")
                    + "This is how USB shortcut worms spread."),
            weight=45, attack=["T1204.002", "T1036", "T1091"],
        ))
    elif interp:
        out.append(Finding(
            id="fs.lnk_interpreter",
            title=f"Shortcut {name} launches {program}",
            severity=Severity.HIGH,
            detail=(f"A shortcut on removable media that starts a script host or "
                    f"command interpreter: `{info.command[:300]}`."),
            weight=30, attack=["T1204.002", "T1059"],
        ))
    elif disguise and program.endswith((".exe", ".scr", ".com", ".pif")) \
            and program != "explorer.exe":
        out.append(Finding(
            id="fs.lnk_masquerade",
            title=f"Shortcut {name} poses as {disguise} but starts {program}",
            severity=Severity.HIGH,
            detail=f"It executes `{info.command[:300]}` instead of opening a folder.",
            weight=30, attack=["T1036", "T1204.002"],
        ))

    raw_args = info.arguments
    if len(raw_args) - len(raw_args.lstrip()) >= 40 or re.search(r"\s{100,}", raw_args):
        out.append(Finding(
            id="fs.lnk_padded_arguments",
            title=f"Shortcut {name} hides its command behind padding",
            severity=Severity.HIGH,
            detail=("The arguments are padded with whitespace so the Properties "
                    "dialog's Target box shows only the harmless start of the "
                    "command."),
            weight=25, attack=["T1027"],
        ))
    if interp and info.show_command == SW_SHOWMINNOACTIVE:
        out.append(Finding(
            id="fs.lnk_hidden_window",
            title=f"Shortcut {name} runs minimised and unfocused",
            severity=Severity.MEDIUM,
            detail="Starts its interpreter with no visible window to notice.",
            weight=12, attack=["T1564.003"],
        ))
    return out


def check_script(path: str, text: str) -> list[Finding]:
    """Worm-specific script behaviour the generic intent rules do not name."""
    name = posixpath.basename(path)
    out: list[Finding] = []
    attack: list[str] = []
    did: list[str] = []
    if _INSTALL_SYS.search(text):
        did.append("copies a file into System32")
        attack.append("T1036.005")
    if _RUNDLL.search(text):
        did.append("runs a DLL through rundll32")
        attack.append("T1218.011")
    if _REGSVR.search(text):
        did.append("registers a DLL silently with regsvr32")
        attack.append("T1218.010")
    if did and _SELF_DIR.search(text):
        out.append(Finding(
            id="fs.payload_install",
            title=f"Script installs a payload carried on the drive ({name})",
            severity=Severity.CRITICAL,
            detail=(f"{name} locates itself on the drive and " + ", ".join(did)
                    + ". It takes its payload from the drive, so whatever "
                      "machine runs it is infected from the stick."),
            weight=40, attack=attack,
        ))
    elif did:
        out.append(Finding(
            id="fs.payload_install",
            title=f"Script {', '.join(did)} ({name})",
            severity=Severity.HIGH, detail=f"{name}: " + "; ".join(did) + ".",
            weight=28, attack=attack,
        ))
    if _decoy_target(path, text) is not None and (did or _DEFENDER.search(text)):
        out.append(Finding(
            id="fs.decoy_folder",
            title=f"Script opens a folder as a decoy while it works ({name})",
            severity=Severity.MEDIUM,
            detail=("It opens a folder from the drive in Explorer, so the user "
                    "sees what they expected to see when they clicked."),
            weight=12, attack=["T1036"],
        ))
    return out


def check_drive(view: DriveView, findings: list[Finding]) -> list[Finding]:
    """Drive-level rules, run once after the walk. `findings` is what the
    per-file rules already reported, so the headline can cite them."""
    out: list[Finding] = []

    # The stash: several generated names in one directory, scripts among them.
    stashes: list[str] = []
    for d, names in view.files.items():
        generated = [n for n in names if RANDOM_NAME.match(n)]
        if len(generated) >= 2 and any(n.lower().endswith(tuple(SCRIPT_EXT))
                                       for n in generated):
            stashes.append(d or "/")
            out.append(Finding(
                id="fs.worm_stash",
                title=f"Worm stash: {d or 'the drive root'} holds generated "
                      f"script names ({', '.join(sorted(generated)[:4])})",
                severity=Severity.CRITICAL,
                detail=("Several files named a letter and a run of digits, scripts "
                        "among them, in one directory. Names like these are "
                        "generated by malware so that every infection differs; "
                        "people do not name their own files this way."),
                weight=35, attack=["T1091", "T1036"],
            ))
            break   # one stash finding; more stashes are listed in the headline

    for d in view.hidden_dirs:
        if d.lower() in SYSTEM_DIRS:
            continue
        out.append(Finding(
            id="fs.hidden_system_folder",
            title=f"Folder {d!r} is marked hidden + system",
            severity=Severity.MEDIUM,
            detail=("Windows will not show it, even with 'show hidden files' on. "
                    "Shortcut worms hide the user's real folder this way and put "
                    "a look-alike shortcut in its place."),
            weight=18, attack=["T1564.001"],
        ))
        break

    ids = {f.id for f in findings} | {f.id for f in out}
    lnk_virus = "fs.shortcut_virus_lnk" in ids
    stash = "fs.worm_stash" in ids
    install = "fs.payload_install" in ids
    decoy = "fs.decoy_folder" in ids
    elevate = "fs.privilege_escalation" in ids or "fs.privesc" in ids or any(
        f.id.startswith("fs.") and "privilege" in f.title.lower() for f in findings)
    defender = any("endpoint defences" in f.title.lower() for f in findings)

    if lnk_virus or (stash and (install or decoy or elevate or defender)) \
            or (install and decoy):
        evidence: list[str] = []
        shortcuts = [p for p, i in view.shortcuts if i.program in INTERPRETERS]
        if shortcuts:
            evidence.append(f"launcher shortcut(s): {', '.join(shortcuts[:3])}")
        else:
            evidence.append("no launcher .lnk is left (deleted, or removed by an "
                            "antivirus) but its payload is still here")
        if stashes:
            evidence.append(f"stash: {', '.join(stashes)}")
        if view.disguised_exec:
            evidence.append(f"payload disguised as data: {', '.join(view.disguised_exec[:3])}")
        if install:
            evidence.append("a script that installs the payload on the host")
        if defender:
            evidence.append("a script that adds Windows Defender exclusions")
        if elevate:
            evidence.append("a script that relaunches itself as administrator")

        decoys = sorted({t for p, text in view.scripts
                         if (t := _decoy_target(p, text)) is not None})
        hidden = [d for d in view.hidden_dirs if d.lower() not in SYSTEM_DIRS]
        where = decoys or hidden
        files_line = (f" Your own files are most likely in {', '.join(map(repr, where))}"
                      f" -- the folder the worm opens as its decoy." if where else "")
        view.infection = {
            "launchers": list(view.virus_lnks),
            "stashes": ["" if d == "/" else d for d in stashes],   # "" = root
            "payloads": list(view.disguised_exec),
            "autorun": list(view.autorun),
            "hidden_dirs": hidden,
            "decoys": decoys,
            "label": view.label,
        }
        out.append(Finding(
            id="fs.shortcut_worm",
            title="USB shortcut virus on this drive",
            severity=Severity.CRITICAL,
            detail=("This drive carries a shortcut worm: " + "; ".join(evidence) + "."
                    + files_line
                    + " Do not open it on Windows. To clean it: delete the launcher "
                      "shortcut(s) and the stash folder, then on Windows run "
                      "`attrib -h -s -r /s /d X:\\*` to unhide your files. Any "
                      "Windows machine it was opened on should be checked for the "
                      "installed payload."),
            weight=50, attack=["T1091", "T1204.002", "T1036"],
        ))
    return out


# -- FAT attributes --------------------------------------------------------------
FAT_IOCTL_GET_ATTRIBUTES = 0x80047210     # _IOR('r', 0x10, __u32)
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04


def fat_attributes(path: str) -> int | None:
    """DOS attribute bits of a file on a vfat mount, or None where the
    filesystem does not expose them (exFAT and NTFS on Linux do not)."""
    import fcntl
    import os
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        buf = fcntl.ioctl(fd, FAT_IOCTL_GET_ATTRIBUTES, b"\x00\x00\x00\x00")
        return struct.unpack("<I", buf)[0]
    except OSError:
        return None
    finally:
        os.close(fd)
