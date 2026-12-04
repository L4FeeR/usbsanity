"""Tests for the USB shortcut-virus scanner.

The LNK parser is fed shortcuts built to the spec (cross-checked against the
independent LnkParse3 while writing it), hand-assembled shell item lists, and
truncated/mutated garbage -- a hostile drive chooses the bytes, so the
parser's one job beyond being right is never raising.
"""

import random
import struct
import tempfile
from pathlib import Path

from usbsanity.sandbox import shortcuts as worm
from usbsanity.sandbox.filescan import scan_tree
from usbsanity.sandbox.payloads import make_shortcut_worm_drive
from usbsanity.sandbox.shortcuts import (LnkInfo, build_lnk, check_script,
                                         check_shortcut, parse_lnk)


def tmp() -> Path:
    return Path(tempfile.mkdtemp(prefix="usbsanity-worm-"))


def ids(findings) -> set[str]:
    return {f.id for f in findings}


WSCRIPT = r"C:\Windows\System32\wscript.exe"


class TestParse:
    def test_roundtrip(self):
        info = parse_lnk(build_lnk(WSCRIPT, '/e:VBScript "s\\u1.vbs"',
                                   icon=r"%SystemRoot%\System32\shell32.dll",
                                   icon_index=4, show_command=7,
                                   working_dir=r"C:\Windows"))
        assert info.target == WSCRIPT
        assert info.program == "wscript.exe"
        assert info.arguments == '/e:VBScript "s\\u1.vbs"'
        assert info.icon_index == 4 and info.show_command == 7
        assert info.working_dir == r"C:\Windows"

    def test_not_a_shortcut(self):
        assert parse_lnk(b"") is None
        assert parse_lnk(b"MZ" + b"\x00" * 200) is None
        assert parse_lnk(b"L\x00\x00\x00" + b"\x00" * 100) is None   # wrong CLSID

    def test_idlist_path(self):
        # Shell items: volume "C:\" then file entries Windows, System32, cmd.exe.
        def file_item(name: str) -> bytes:
            body = bytes([0x32, 0]) + b"\x00" * 10 + name.encode() + b"\x00"
            return struct.pack("<H", len(body) + 2) + body
        vol = b"/C:\\" + b"\x00" * 19
        items = struct.pack("<H", len(vol) + 2) + vol
        items += file_item("Windows") + file_item("System32") + file_item("cmd.exe")
        items += b"\x00\x00"
        header = bytearray(build_lnk("x")[:worm.HEADER_SIZE])
        struct.pack_into("<I", header, 0x14, worm.F_HAS_IDLIST)
        info = parse_lnk(bytes(header) + struct.pack("<H", len(items)) + items)
        assert info.target == r"C:\Windows\System32\cmd.exe"
        assert info.program == "cmd.exe"

    def test_environment_block_target(self):
        # `%windir%\system32\cmd.exe` stored only in the ExtraData block.
        header = bytearray(build_lnk("x")[:worm.HEADER_SIZE])
        struct.pack_into("<I", header, 0x14, worm.F_HAS_EXP_STRING | worm.F_UNICODE)
        target = r"%windir%\system32\cmd.exe"
        block = struct.pack("<II", 788, worm.SIG_ENV_BLOCK)
        block += target.encode("cp1252").ljust(260, b"\x00")
        block += target.encode("utf-16-le").ljust(520, b"\x00")
        info = parse_lnk(bytes(header) + block + b"\x00\x00\x00\x00")
        assert info.program == "cmd.exe"

    def test_truncation_never_raises(self):
        data = build_lnk(WSCRIPT, "x" * 50, icon="shell32.dll", icon_index=3)
        for n in range(len(data)):
            parse_lnk(data[:n])

    def test_mutation_never_raises(self):
        rng = random.Random(1337)
        base = bytearray(build_lnk(WSCRIPT, "a b c", icon="shell32.dll"))
        for _ in range(3000):
            data = bytearray(base)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(20, len(data))] = rng.randrange(256)
            parse_lnk(bytes(data))

    def test_huge_counts_rejected(self):
        data = bytearray(build_lnk(WSCRIPT, "args"))
        # Point the arguments' character count far past the end of the file.
        off = data.index("args".encode("utf-16-le")) - 2
        struct.pack_into("<H", data, off, 0xFFFF)
        assert parse_lnk(bytes(data)) is None


def view(dirs=None, files=None, label="") -> worm.DriveView:
    return worm.DriveView(label=label, dirs=dirs or {}, files=files or {})


class TestShortcutRules:
    def test_folder_lookalike_running_script_is_the_virus(self):
        v = view(dirs={"": ["Photos", "sysvolume"]},
                 files={"": ["Photos.lnk"], "sysvolume": ["u123456.vbs"]})
        info = LnkInfo(target=WSCRIPT, arguments=r'"sysvolume\u123456.vbs"')
        found = check_shortcut("Photos.lnk", info, v)
        assert "fs.shortcut_virus_lnk" in ids(found)

    def test_named_after_volume_label(self):
        info = LnkInfo(target=r"C:\Windows\System32\cmd.exe", arguments="/c start x")
        found = check_shortcut("KINGSTON.lnk", info, view(label="KINGSTON"))
        assert "fs.shortcut_virus_lnk" in ids(found)

    def test_folder_icon_alone_with_interpreter(self):
        info = LnkInfo(target=WSCRIPT, arguments="a.vbs",
                       icon_location=r"%SystemRoot%\system32\SHELL32.dll", icon_index=4)
        assert "fs.shortcut_virus_lnk" in ids(check_shortcut("Docs.lnk", info, view()))

    def test_plain_interpreter_shortcut_is_high_not_virus(self):
        info = LnkInfo(target=r"C:\Windows\System32\cmd.exe", arguments="/k")
        found = ids(check_shortcut("Command Prompt.lnk", info, view()))
        assert found == {"fs.lnk_interpreter"}

    def test_ordinary_shortcuts_are_clean(self):
        cases = [("LibreOffice.lnk",
                  LnkInfo(target=r"C:\Program Files\LibreOffice\program\soffice.exe")),
                 # Named like the folder, but it really does just open it.
                 ("Photos.lnk", LnkInfo(target=r"C:\Windows\explorer.exe",
                                        arguments='"Photos"')),
                 ("Photos.lnk", LnkInfo(target=r"D:\Photos"))]
        v = view(dirs={"": ["Photos"]})
        for name, info in cases:
            assert check_shortcut(name, info, v) == [], name

    def test_program_posing_as_folder(self):
        info = LnkInfo(target=r"C:\Users\x\AppData\Local\Temp\svch0st.exe")
        found = ids(check_shortcut("Photos.lnk", info, view(dirs={"": ["Photos"]})))
        assert found == {"fs.lnk_masquerade"}

    def test_padding_and_hidden_window(self):
        info = LnkInfo(target=WSCRIPT, arguments=" " * 200 + "x.vbs", show_command=7)
        found = ids(check_shortcut("a.lnk", info, view()))
        assert {"fs.lnk_padded_arguments", "fs.lnk_hidden_window"} <= found


class TestScriptRules:
    BAT = ('@echo off\nexplorer "%~dp0..\\Docs"\n'
           'copy /Y "%~dp0u1.dat" "C:\\Windows\\System32\\u1.dll"\n'
           "C:\\Windows\\System32\\rundll32.exe C:\\Windows\\System32\\u1.dll,Go 1\n")

    def test_installer_and_decoy(self):
        found = check_script("sysvolume/u2.bat", self.BAT)
        assert {"fs.payload_install", "fs.decoy_folder"} <= ids(found)
        install = next(f for f in found if f.id == "fs.payload_install")
        assert "T1218.011" in install.attack

    def test_decoy_target_resolves_on_drive(self):
        assert worm._decoy_target("sysvolume/u2.bat", self.BAT) == "Docs"
        # A path that climbs out of the drive is not a decoy on it.
        assert worm._decoy_target("a.bat", 'explorer "%~dp0..\\..\\x"\n') is None
        assert worm._decoy_target("a.bat", 'explorer "C:\\Users"\n') is None

    def test_just_opening_a_folder_is_fine(self):
        assert check_script("open.bat", 'explorer "%~dp0Docs"\n') == []


class TestDrive:
    def test_sample_worm_drive(self):
        root = make_shortcut_worm_drive(tmp() / "MYDRIVE")
        result = scan_tree(root, label="MYDRIVE")
        found = ids(result.findings)
        assert {"fs.shortcut_worm", "fs.shortcut_virus_lnk", "fs.worm_stash",
                "fs.payload_install", "fs.disguised_executable",
                "fs.lnk_padded_arguments"} <= found
        headline = next(f for f in result.findings if f.id == "fs.shortcut_worm")
        assert result.findings[0] is headline           # it leads the report
        assert "'MYDRIVE'" in headline.detail           # where the files went
        assert "MYDRIVE.lnk" in headline.detail
        assert result.score == 100
        lnk = next(n for n in result.notable if n.path == "MYDRIVE.lnk")
        assert lnk.magic == "shortcut"

    def test_launcher_already_deleted(self):
        # The real-world case: an antivirus removed the .lnk, the stash stayed.
        root = make_shortcut_worm_drive(tmp() / "MYDRIVE")
        (root / "MYDRIVE.lnk").unlink()
        result = scan_tree(root, label="MYDRIVE")
        headline = next(f for f in result.findings if f.id == "fs.shortcut_worm")
        assert "no launcher .lnk is left" in headline.detail
        assert "fs.shortcut_virus_lnk" not in ids(result.findings)

    def test_numbered_files_alone_are_not_a_worm(self):
        # A camera or a scanner names files like this too -- no scripts, no worm.
        root = tmp()
        for n in ("dsc00001.jpg", "dsc00002.jpg", "img123456.png"):
            (root / n).write_bytes(b"\xff\xd8\xff" + b"\x00" * 32)
        found = ids(scan_tree(root).findings)
        assert not found & {"fs.worm_stash", "fs.shortcut_worm"}

    def test_clean_drive_with_a_normal_shortcut(self):
        root = tmp()
        (root / "Docs").mkdir()
        (root / "Docs" / "a.pdf").write_bytes(b"%PDF-1.4" + b"\x00" * 32)
        (root / "LibreOffice.lnk").write_bytes(
            build_lnk(r"C:\Program Files\LibreOffice\program\soffice.exe"))
        found = ids(scan_tree(root).findings)
        assert not any(i.startswith(("fs.lnk", "fs.shortcut", "fs.worm")) for i in found)

    def test_disguised_executable_but_not_drivers(self):
        root = tmp()
        (root / "payload.dat").write_bytes(b"MZ" + b"\x00" * 64)
        (root / "driver.sys").write_bytes(b"MZ" + b"\x00" * 64)
        (root / "BOOTX64.EFI").write_bytes(b"MZ" + b"\x00" * 64)
        result = scan_tree(root)
        hits = [f for f in result.findings if f.id == "fs.disguised_executable"]
        assert len(hits) == 1 and "payload.dat" in hits[0].title

    def test_fat_attributes_absent_off_vfat(self):
        assert worm.fat_attributes(str(tmp())) is None
