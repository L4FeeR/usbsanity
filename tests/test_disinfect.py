"""Tests for cleaning a USB shortcut worm off a drive.

The rule that matters most is the one about what is *not* touched: the
user's files, anything outside the drive, anything behind a symlink. Then
that nothing is lost -- every removed file is in quarantine, hashed, before
its original goes -- and that the daemon only cleans a drive whose scan found
a worm, when it is enforcing, once at a time.
"""

import hashlib
import json
import os
import stat
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from usbsanity import cli
from usbsanity.core.events import Event, EventBus, Topic
from usbsanity.core.models import StorageReport
from usbsanity.forensics import describe
from usbsanity.ipc import EventClient, EventServer, protocol as P
from usbsanity.sandbox.disinfect import (QUARANTINE_SUFFIX, CleanItem, CleanPlan,
                                         apply_clean, plan_clean)
from usbsanity.sandbox.filescan import scan_tree
from usbsanity.sandbox.payloads import _device, make_shortcut_worm_drive


def tmp() -> Path:
    return Path(tempfile.mkdtemp(prefix="usbsanity-clean-"))


def infected():
    base = tmp()
    root = make_shortcut_worm_drive(base / "MYDRIVE")
    result = scan_tree(root, label="MYDRIVE")
    assert result.infection
    return base, root, result


def tree(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


class TestPlan:
    def test_targets_only_the_worm(self):
        _, root, result = infected()
        plan = plan_clean(root, result.infection)
        paths = {i.path for i in plan.quarantine}
        assert paths == {"MYDRIVE.lnk", "sysvolume/u104729.vbs",
                         "sysvolume/u738201.bat", "sysvolume/u902113.dat"}
        assert plan.remove_dirs == ["sysvolume"]
        assert plan.keep == ["MYDRIVE"]
        assert not any(p.startswith("MYDRIVE/") for p in paths)

    def test_no_infection_no_plan(self):
        assert plan_clean(tmp(), None).empty

    def test_stash_shared_with_user_files_keeps_them(self):
        _, root, result = infected()
        (root / "sysvolume" / "my-notes.txt").write_text("mine")
        plan = plan_clean(root, result.infection)
        assert "sysvolume/my-notes.txt" not in {i.path for i in plan.quarantine}

    def test_root_stash(self):
        root = tmp()
        (root / "u111111.vbs").write_text("x")
        (root / "holiday.jpg").write_bytes(b"\xff\xd8\xff")
        plan = plan_clean(root, {"stashes": [""], "label": "X"})
        assert {i.path for i in plan.quarantine} == {"u111111.vbs"}
        assert plan.remove_dirs == []              # never the drive root


class TestApply:
    def test_quarantines_and_cleans(self):
        base, root, result = infected()
        before = {p: hashlib.sha256((root / p).read_bytes()).hexdigest()
                  for p in ("MYDRIVE.lnk", "sysvolume/u902113.dat")}
        user_files = {p for p in tree(root) if p.startswith("MYDRIVE/")}
        out = apply_clean(root, plan_clean(root, result.infection), base / "q")

        assert out.ok and len(out.moved) == 4 and not out.failed
        assert tree(root) == user_files | {"MYDRIVE"}            # only yours left
        assert out.removed_dirs == ["sysvolume"]
        manifest = json.loads(Path(out.manifest).read_text())
        stored = {m["original"]: m for m in manifest["files"]}
        for rel, digest in before.items():
            copy = Path(out.quarantine) / stored[rel]["stored"]
            assert copy.name.endswith(QUARANTINE_SUFFIX)
            assert hashlib.sha256(copy.read_bytes()).hexdigest() == digest
            assert stat.S_IMODE(copy.stat().st_mode) == 0o400
        assert scan_tree(root, label="MYDRIVE").infection is None

    def test_symlink_in_stash_is_not_followed(self):
        base, root, result = infected()
        outside = base / "precious.txt"
        outside.write_text("do not touch")
        (root / "sysvolume" / "u222222.vbs").symlink_to(outside)
        out = apply_clean(root, plan_clean(root, result.infection), base / "q")
        assert outside.read_text() == "do not touch"
        assert any(f["path"] == "sysvolume/u222222.vbs" for f in out.failed)
        assert (root / "sysvolume" / "u222222.vbs").is_symlink()   # left alone

    def test_symlinked_stash_dir_escaping_the_drive(self):
        base = tmp()
        root = base / "drive"
        root.mkdir()
        elsewhere = base / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "u333333.vbs").write_text("host file")
        (root / "stash").symlink_to(elsewhere)
        plan = CleanPlan(quarantine=[CleanItem("stash/u333333.vbs", "x")])
        out = apply_clean(root, plan, base / "q")
        assert (elsewhere / "u333333.vbs").exists()
        assert out.failed and out.failed[0]["error"] == "outside the drive"

    def test_path_escape_rejected(self):
        base = tmp()
        root = base / "drive"
        root.mkdir()
        (base / "victim").write_text("x")
        out = apply_clean(root, CleanPlan(quarantine=[CleanItem("../victim", "x")]),
                          base / "q")
        assert (base / "victim").exists() and out.failed

    def test_failure_leaves_the_original(self):
        base, root, _ = infected()
        plan = CleanPlan(quarantine=[CleanItem("MYDRIVE.lnk", "x"),
                                     CleanItem("does-not-exist.vbs", "x")])
        out = apply_clean(root, plan, base / "q")
        assert not (root / "MYDRIVE.lnk").exists()            # the good one went
        assert [f["path"] for f in out.failed] == ["does-not-exist.vbs"]
        assert not out.ok

    def test_two_cleans_same_second_do_not_collide(self):
        base, root, result = infected()
        q = base / "q"
        a = apply_clean(root, plan_clean(root, result.infection), q)
        b = apply_clean(root, CleanPlan(label="MYDRIVE"), q)
        assert a.quarantine != b.quarantine

    def test_unhide_reports_unsupported_off_vfat(self):
        base, root, result = infected()
        out = apply_clean(root, plan_clean(root, result.infection), base / "q")
        assert out.unhide_supported is False and out.unhidden == 0


class TestCli:
    def test_sample_clean(self, capsys):
        q = tmp()
        assert cli.main(["clean", "--sample", "--yes", "--quarantine", str(q)]) == 0
        out = capsys.readouterr().out
        assert "drive is clean" in out
        assert len(list(q.glob("*/manifest.json"))) == 1

    def test_dry_run_changes_nothing(self, capsys):
        _, root, _ = infected()
        before = tree(root)
        assert cli.main(["clean", str(root), "--dry-run"]) == 0
        assert tree(root) == before
        assert "dry run" in capsys.readouterr().out

    def test_clean_drive_says_so(self, capsys):
        root = tmp()
        (root / "a.txt").write_text("hi")
        assert cli.main(["clean", str(root)]) == 0
        assert "no shortcut virus" in capsys.readouterr().out


class TestReportAndProtocol:
    def test_storage_report_cleanable(self):
        r = StorageReport(device=_device("0781", "5581", "SanDisk", "Cruzer", "9-2"))
        assert r.to_dict()["cleanable"] is False
        r.infections["sdb1"] = {"stashes": ["sysvolume"]}
        d = r.to_dict()
        assert d["cleanable"] is True and d["infections"]["sdb1"]

    def test_clean_needs_a_devpath(self):
        assert P.parse_command('{"cmd":"clean"}') is None
        assert P.parse_command('{"cmd":"clean","devpath":"9-2"}') == \
            {"cmd": "clean", "devpath": "9-2"}

    def test_server_turns_clean_into_user_clean(self, tmp_path):
        bus = EventBus()
        srv = EventServer(bus, socket_path=tmp_path / "s.sock", owner_uid=os.getuid())
        seen, commands = [], []
        bus.subscribe(Topic.USER_CLEAN, lambda e: seen.append(e.payload))
        bus.subscribe(Topic.USER_COMMAND, lambda e: commands.append(e.payload))
        srv.start()
        try:
            with EventClient(tmp_path / "s.sock").connect(timeout=2) as client:
                client.clean("9-2")
                for _ in range(200):
                    if seen:
                        break
                    threading.Event().wait(0.01)
        finally:
            srv.stop()
        assert seen and seen[0]["devpath"] == "9-2" and seen[0]["uid"] == os.getuid()
        assert commands == []        # not mistaken for an allow/block

    def test_cleaned_event_streams(self):
        assert Topic.STORAGE_CLEANED in __import__(
            "usbsanity.ipc.server", fromlist=["DEFAULT_TOPICS"]).DEFAULT_TOPICS

    def test_forensics_describes_it(self):
        assert "2 file(s) quarantined" in describe(
            {"ts": 1, "event": "storage.cleaned", "moved": 2, "failed": 0})


class TestWorker:
    def test_option_like_nodes_never_reach_mount(self):
        from usbsanity.sandbox import _scanworker as W
        for node in ("--clean", "-rf", "relative/sdb1", "/etc/passwd"):
            assert W._check_node(node)
        assert W._check_node("/dev/sdb1") is None
        assert "refusing" in W.mount_and_scan("--bind", "vfat")["error"]
        assert "refusing" in W.mount_and_clean("-o", "vfat", "/tmp/q", {})["error"]


class TestDaemonGate:
    """Daemon._on_storage / _on_clean on a stub: no root, no USB bus."""

    def stub(self, enforce=True):
        from usbsanity.daemon import Daemon
        calls = []
        d = SimpleNamespace(
            config=SimpleNamespace(interceptor=SimpleNamespace(enforce=enforce)),
            _infected={}, _cleaning=set(), _infected_lock=threading.Lock(),
            storage=SimpleNamespace(clean_async=lambda dev, q, requested_by=None:
                                    calls.append((dev.devpath, requested_by))))
        return Daemon, d, calls

    def report(self, cleanable: bool) -> StorageReport:
        r = StorageReport(device=_device("0781", "5581", "SanDisk", "Cruzer", "9-2"))
        if cleanable:
            r.infections["sdb1"] = {"stashes": ["sysvolume"]}
        return r

    def test_cleans_only_an_infected_drive_once(self):
        Daemon, d, calls = self.stub()
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "9-2", "uid": 1000}))
        assert calls == []                                   # never scanned infected
        Daemon._on_storage(d, Event(Topic.SANDBOX_STORAGE, self.report(True)))
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "9-2", "uid": 1000}))
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "9-2", "uid": 1000}))
        assert calls == [("9-2", 1000)]                      # second click ignored
        # The rescan comes back clean: no longer cleanable.
        Daemon._on_storage(d, Event(Topic.SANDBOX_STORAGE, self.report(False)))
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "9-2"}))
        assert len(calls) == 1

    def test_observe_only_never_modifies(self):
        Daemon, d, calls = self.stub(enforce=False)
        Daemon._on_storage(d, Event(Topic.SANDBOX_STORAGE, self.report(True)))
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "9-2"}))
        assert calls == []
