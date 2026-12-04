"""Scanning and cleaning a drive through the desktop's own mount.

This is the path that catches a USB shortcut virus on an ordinary-looking
flash drive: observe-only mode, or a drive let through without
`inspect_storage`, gets its files read once the session has mounted it.
"""

import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

from usbsanity.core.config import SandboxConfig
from usbsanity.core.events import Event, EventBus, Topic
from usbsanity.core.models import Decision, Verdict
from usbsanity.sandbox import storage as ST
from usbsanity.sandbox.payloads import _device, make_shortcut_worm_drive

MOUNTINFO = (
    "22 1 0:21 / / rw,relatime - btrfs /dev/nvme0n1p7 rw\n"
    "97 30 8:17 / /run/media/me/My\\040Drive rw,nosuid - exfat /dev/sdb1 rw\n"
    "98 30 8:17 / /mnt/again rw - exfat /dev/sdb1 rw\n"
    "99 30 8:18 / /run/media/me/EFI rw - vfat /dev/sdb2 rw\n"
    "garbage line without separator\n"
)


def worm_drive() -> Path:
    return make_shortcut_worm_drive(Path(tempfile.mkdtemp(prefix="usbsanity-m-")) / "MYDRIVE")


class TestMountinfo:
    def test_parse_unescapes(self):
        rows = ST.parse_mountinfo(MOUNTINFO)
        assert ("/dev/sdb1", "/run/media/me/My Drive", "exfat") in rows
        assert len(rows) == 4                               # garbage skipped

    def test_mounted_partitions_first_mount_each(self, monkeypatch):
        monkeypatch.setattr(ST, "block_nodes",
                            lambda dev: [Path("/dev/sdb1"), Path("/dev/sdb2")])
        found = ST.mounted_partitions(SimpleNamespace(), MOUNTINFO)
        assert [(str(n), m) for n, m, _ in found] == [
            ("/dev/sdb1", "/run/media/me/My Drive"), ("/dev/sdb2", "/run/media/me/EFI")]

    def test_not_mounted(self, monkeypatch):
        monkeypatch.setattr(ST, "block_nodes", lambda dev: [Path("/dev/sdc1")])
        assert ST.mounted_partitions(SimpleNamespace(), MOUNTINFO) == []


class TestScanAndClean:
    def cage(self):
        return ST.StorageCage(EventBus(), SandboxConfig())

    def test_scan_finds_the_worm(self):
        root = worm_drive()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        report = self.cage().scan_mounted(dev, [(Path("/dev/sdb1"), str(root), "exfat")])
        d = report.to_dict()
        assert d["verdict"] == "block" and d["cleanable"] and d["via"] == "desktop"
        assert d["mountpoints"] == [str(root)]
        assert report.infections["sdb1"]["stashes"] == ["sysvolume"]

    def test_clean_through_the_mount(self, tmp_path):
        root = worm_drive()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        mounts = [(Path("/dev/sdb1"), str(root), "exfat")]
        result = self.cage().clean_mounted(dev, mounts, tmp_path / "q")
        assert result["ok"] and result["moved"] == 4 and result["via"] == "desktop"
        assert not (root / "sysvolume").exists() and (root / "MYDRIVE").is_dir()
        assert not self.cage().scan_mounted(dev, mounts).cleanable

    def test_clean_run_rescans_through_the_mount(self, tmp_path, monkeypatch):
        root = worm_drive()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        monkeypatch.setattr(ST, "mounted_partitions",
                            lambda d, *_: [(Path("/dev/sdb1"), str(root), "exfat")])
        cage = self.cage()
        seen = []
        cage.bus.subscribe(Topic.STORAGE_CLEANED, lambda e: seen.append(("cleaned", e.payload)))
        cage.bus.subscribe(Topic.SANDBOX_STORAGE, lambda e: seen.append(("storage", e.payload)))
        cage._run = lambda d: (_ for _ in ()).throw(AssertionError("must not remount"))
        cage._clean_run(dev, tmp_path / "q", 1000)
        assert [k for k, _ in seen] == ["cleaned", "storage"]
        assert seen[0][1].to_dict()["ok"] and seen[1][1].verdict is Verdict.ALLOW

    def test_watch_waits_for_the_mount(self, monkeypatch, tmp_path):
        root = worm_drive()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        dev.syspath = str(tmp_path)                         # "still plugged in"
        calls = {"n": 0}

        def mounts(d, *_):
            calls["n"] += 1
            return [] if calls["n"] < 3 else [(Path("/dev/sdb1"), str(root), "exfat")]
        monkeypatch.setattr(ST, "mounted_partitions", mounts)
        monkeypatch.setattr(ST.time, "sleep", lambda s: None)
        cage = self.cage()
        got = []
        cage.bus.subscribe(Topic.SANDBOX_STORAGE, lambda e: got.append(e.payload))
        cage._passive.add(dev.syspath)
        cage._watch_mounted(dev)
        assert got and got[0].cleanable
        assert dev.syspath not in cage._passive

    def test_watch_gives_up_when_unplugged(self, monkeypatch):
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        dev.syspath = "/nonexistent/usb/9-2"
        monkeypatch.setattr(ST, "mounted_partitions", lambda d, *_: [])
        cage = self.cage()
        got = []
        cage.bus.subscribe(Topic.SANDBOX_STORAGE, lambda e: got.append(e))
        cage._watch_mounted(dev)
        assert got == []

    def test_one_watch_per_device(self, monkeypatch):
        cage = self.cage()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        monkeypatch.setattr(cage, "_watch_mounted", lambda d: None)
        assert cage.watch_mounted_async(dev)
        assert not cage.watch_mounted_async(dev)


class TestDaemonTriggers:
    def stub(self, enforce=False, scan_mounted=True):
        from usbsanity.daemon import Daemon
        watched = []
        d = SimpleNamespace(
            config=SimpleNamespace(
                interceptor=SimpleNamespace(enforce=enforce),
                sandbox=SimpleNamespace(enabled=True, scan_mounted=scan_mounted)),
            storage=SimpleNamespace(watch_mounted_async=lambda dev: watched.append(dev.devpath)))
        return Daemon, d, watched

    def drive(self):
        from usbsanity.analyzer.samples import normal_flash_drive
        dev = normal_flash_drive()
        dev.devpath = "4-2"
        return dev

    def test_observe_only_allow_scans(self):
        Daemon, d, watched = self.stub()
        dec = Decision(device=self.drive(), verdict=Verdict.ALLOW, reason="x", enforced=False)
        Daemon._scan_when_mounted(d, self.drive(), dec)
        assert watched == ["4-2"]

    def test_switch_off(self):
        Daemon, d, watched = self.stub(scan_mounted=False)
        Daemon._scan_when_mounted(d, self.drive(), Decision(
            device=self.drive(), verdict=Verdict.ALLOW, reason="x"))
        assert watched == []

    def test_not_for_keyboards_or_blocked(self):
        from usbsanity.analyzer.samples import badusb_flash_drive, normal_keyboard
        Daemon, d, watched = self.stub()
        for dev, verdict in ((normal_keyboard(), Verdict.ALLOW),
                             (badusb_flash_drive(), Verdict.ALLOW),
                             (self.drive(), Verdict.BLOCK)):
            Daemon._scan_when_mounted(d, dev, Decision(device=dev, verdict=verdict, reason=""))
        assert watched == []

    def test_enforced_inspect_left_to_the_sandbox(self):
        Daemon, d, watched = self.stub(enforce=True)
        Daemon._scan_when_mounted(d, self.drive(), Decision(
            device=self.drive(), verdict=Verdict.INSPECT, reason="", sandbox="storage",
            enforced=True))
        assert watched == []

    def test_observe_only_clean_needs_a_mounted_drive(self, monkeypatch):
        from usbsanity.daemon import Daemon
        calls = []
        d = SimpleNamespace(
            config=SimpleNamespace(interceptor=SimpleNamespace(enforce=False)),
            _infected={"4-2": self.drive()}, _cleaning=set(),
            _infected_lock=threading.Lock(),
            storage=SimpleNamespace(clean_async=lambda dev, q, requested_by=None:
                                    calls.append(dev.devpath)))
        monkeypatch.setattr(ST, "mounted_partitions", lambda dev, *_: [])
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "4-2"}))
        assert calls == []
        monkeypatch.setattr(ST, "mounted_partitions",
                            lambda dev, *_: [(Path("/dev/sdb1"), "/run/media/x", "exfat")])
        Daemon._on_clean(d, Event(Topic.USER_CLEAN, {"devpath": "4-2"}))
        assert calls == ["4-2"]


class TestWatchForever:
    def test_zero_wait_keeps_watching_until_mounted(self, monkeypatch, tmp_path):
        root = worm_drive()
        dev = _device("0781", "5581", "SanDisk", "Cruzer", "9-2")
        dev.syspath = str(tmp_path)
        cfg = SandboxConfig()
        assert cfg.mounted_wait_seconds == 0                 # default: until unplugged
        calls = {"n": 0}

        def mounts(d, *_):
            calls["n"] += 1                                  # mounted on the 500th look
            return [] if calls["n"] < 500 else [(Path("/dev/sdb1"), str(root), "exfat")]
        monkeypatch.setattr(ST, "mounted_partitions", mounts)
        monkeypatch.setattr(ST.time, "sleep", lambda s: None)
        cage = ST.StorageCage(EventBus(), cfg)
        got = []
        cage.bus.subscribe(Topic.SANDBOX_STORAGE, lambda e: got.append(e.payload))
        cage._watch_mounted(dev)
        assert got and got[0].cleanable


class TestScanCommand:
    def test_protocol(self):
        from usbsanity.ipc import protocol as P
        assert P.parse_command('{"cmd":"scan","devpath":"4-2"}') == {"cmd": "scan",
                                                                    "devpath": "4-2"}
        assert P.parse_command('{"cmd":"scan"}') is None

    def test_server_publishes_user_scan(self, tmp_path):
        import os
        from usbsanity.ipc import EventClient, EventServer
        bus = EventBus()
        seen = []
        bus.subscribe(Topic.USER_SCAN, lambda e: seen.append(e.payload))
        srv = EventServer(bus, socket_path=tmp_path / "s.sock", owner_uid=os.getuid())
        srv.start()
        try:
            with EventClient(tmp_path / "s.sock").connect(timeout=2) as c:
                c.scan("4-2")
                for _ in range(200):
                    if seen:
                        break
                    threading.Event().wait(0.01)
        finally:
            srv.stop()
        assert seen and seen[0]["devpath"] == "4-2"

    def daemon(self, dev, mounts):
        from usbsanity.daemon import Daemon
        calls = []
        bus = EventBus()
        d = SimpleNamespace(
            bus=bus,
            inventory=SimpleNamespace(device=lambda p: dev if dev and p == dev.devpath else None),
            storage=SimpleNamespace(
                inspect_async=lambda x: calls.append(("sandbox", x.devpath)),
                scan_mounted=lambda x, m: calls.append(("mounted", x.devpath)) or
                SimpleNamespace(device=x)))
        return Daemon, d, calls

    def test_unmounted_drive_gets_the_sandboxed_scan(self, monkeypatch):
        from usbsanity.analyzer.samples import normal_flash_drive
        dev = normal_flash_drive()
        dev.devpath = "4-2"
        Daemon, d, calls = self.daemon(dev, [])
        monkeypatch.setattr(ST, "mounted_partitions", lambda x, *_: [])
        Daemon._on_scan(d, Event(Topic.USER_SCAN, {"devpath": "4-2", "uid": 1000}))
        assert calls == [("sandbox", "4-2")]

    def test_mounted_drive_is_read_through_its_mount(self, monkeypatch):
        from usbsanity.analyzer.samples import normal_flash_drive
        dev = normal_flash_drive()
        dev.devpath = "4-2"
        Daemon, d, calls = self.daemon(dev, [])
        monkeypatch.setattr(ST, "mounted_partitions",
                            lambda x, *_: [(Path("/dev/sdb1"), "/run/media/x", "exfat")])
        published = []
        d.bus.subscribe(Topic.SANDBOX_STORAGE, lambda e: published.append(e.payload))
        Daemon._on_scan(d, Event(Topic.USER_SCAN, {"devpath": "4-2"}))
        for _ in range(200):
            if published:
                break
            threading.Event().wait(0.01)
        assert calls == [("mounted", "4-2")] and published

    def test_not_for_keyboards_or_unknown_ports(self, monkeypatch):
        from usbsanity.analyzer.samples import badusb_flash_drive
        dev = badusb_flash_drive()
        dev.devpath = "7-1"
        Daemon, d, calls = self.daemon(dev, [])
        Daemon._on_scan(d, Event(Topic.USER_SCAN, {"devpath": "7-1"}))   # can type
        Daemon._on_scan(d, Event(Topic.USER_SCAN, {"devpath": "9-9"}))   # nothing there
        assert calls == []


class TestScanButton:
    def test_button_only_for_unread_drives(self):
        import os
        import pytest
        pytest.importorskip("PyQt6.QtWidgets")
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        app = QApplication.instance() or QApplication([])
        from usbsanity.ui.demo import demo_messages
        from usbsanity.ui.qt import MainWindow
        from usbsanity.ui.state import AlertStore
        sent = []
        w = MainWindow(AlertStore(), lambda c, d: sent.append((c, d)) or True, tray=False)
        w.on_connected(True, "t")
        for m in demo_messages():
            w.on_message(m)
        w.render()
        w.open_device("7-2")                       # a drive, never scanned
        det = w.devices.detail
        assert det.scan.isEnabled() and det.scan.text() == "Scan drive"
        det.scan.click()
        assert sent == [("scan", "7-2")]
        assert w.registry.get("7-2").state == "inspecting"
        assert not det.scan.isEnabled()            # no double scan
        w.open_device("8-2")                       # a keyboard
        assert not det.scan.isEnabled()
        w.open_device("7-3")                       # scanned already
        assert det.scan.text() == "Scan again"
