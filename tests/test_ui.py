"""Tests for M8's on-screen UI (PyQt6).

`AlertStore` holds every rule about what is on screen and has no Qt, so most
of this runs anywhere. The widget tests run headless on Qt's offscreen
platform and are skipped where PyQt6 is not installed -- the daemon never
needs it, so neither should the core test suite.
"""

import os
import time

import pytest

from usbsanity.ui.demo import demo_clean_result, demo_messages
from usbsanity.ui.state import AlertStore


def ev(topic, devpath="7-1", **payload):
    payload.setdefault("device", {"devpath": devpath, "label": "Thing",
                                  "vid_pid": "dead:beef"})
    return {"type": "event", "topic": topic, "payload": payload}


F = [{"id": "x", "title": "Flash drive that can also type", "detail": "why"}]


class TestStore:
    def test_block_assessment_makes_a_card(self):
        s = AlertStore()
        assert s.handle(ev("device.analyzed", verdict="block", score=90, findings=F))
        a = s.get("7-1")
        assert (a.verdict, a.score, a.findings, a.actionable) == \
            ("block", 90, ["Flash drive that can also type"], False)

    def test_allow_assessment_does_not(self):
        s = AlertStore()
        assert not s.handle(ev("device.analyzed", verdict="allow", score=0))
        assert len(s) == 0

    def test_decision_keeps_score_and_findings(self):
        s = AlertStore()
        s.handle(ev("device.analyzed", verdict="block", score=90, findings=F))
        s.handle(ev("policy.decision", verdict="block", reason="over threshold"))
        a = s.get("7-1")
        assert a.score == 90 and a.findings and a.reason == "over threshold"

    def test_only_prompt_is_actionable(self):
        s = AlertStore()
        s.handle(ev("policy.decision", verdict="prompt", reason="held"))
        assert s.get("7-1").actionable
        s.handle(ev("policy.decision", verdict="block"))
        assert not s.get("7-1").actionable

    def test_allow_decision_and_unplug_resolve(self):
        s = AlertStore()
        s.handle(ev("policy.decision", verdict="prompt"))
        assert s.handle(ev("policy.decision", verdict="allow")) and len(s) == 0
        s.handle(ev("policy.decision", verdict="prompt"))
        assert s.handle(ev("device.removed")) and len(s) == 0

    def test_cage_report_carries_payload(self):
        s = AlertStore()
        s.handle(ev("sandbox.report", verdict="block", score=100,
                    transcript="[GUI+r]powershell", findings=F,
                    shortcuts=[{"chord": "GUI+r", "action": "opens Run"}]))
        a = s.get("7-1")
        assert a.transcript == "[GUI+r]powershell"
        assert a.shortcuts == ["GUI+r → opens Run"]

    def test_clean_lifecycle(self):
        s = AlertStore()
        s.handle(ev("sandbox.storage", verdict="block", score=100, findings=F,
                    cleanable=True))
        assert s.get("7-1").cleanable and "shortcut virus" in s.get("7-1").status
        s.handle(ev("policy.decision", verdict="block"))
        assert s.get("7-1").cleanable                  # survives the decision
        s.cleaning("7-1")
        a = s.get("7-1")
        assert not a.cleanable and a.status.startswith("Cleaning")
        s.handle(ev("sandbox.cleaned", ok=True, moved=4, quarantine="/q/x"))
        assert "4 file(s)" in s.get("7-1").status and "/q/x" in s.get("7-1").status
        s.handle(ev("sandbox.storage", verdict="allow", score=0, cleanable=False))
        assert len(s) == 0                             # rescan came back clean

    def test_failed_clean_says_why(self):
        s = AlertStore()
        s.handle(ev("sandbox.storage", verdict="block", cleanable=True))
        s.handle(ev("sandbox.cleaned", ok=False, error="mount failed", failed=0))
        assert "mount failed" in s.get("7-1").status

    def test_decided_is_optimistic(self):
        s = AlertStore()
        s.handle(ev("policy.decision", verdict="prompt"))
        s.decided("7-1")
        assert len(s) == 0

    def test_snapshot_replays_backlog(self):
        s = AlertStore()
        msg = {"type": "snapshot",
               "held": [{"devpath": "4-2", "label": "Held", "vid_pid": "a:b",
                         "reason": "held"}],
               "recent": [ev("device.analyzed", "9-1", verdict="block", score=80),
                          ev("policy.decision", "9-1", verdict="allow")]}
        assert s.handle(msg)
        assert list(s.alerts) == ["4-2"]               # 9-1 was resolved in the backlog
        assert s.get("4-2").actionable

    def test_junk_is_ignored(self):
        s = AlertStore()
        for msg in ({"type": "hello"}, {"type": "event", "topic": "x", "payload": "str"},
                    {"type": "event", "topic": "policy.decision", "payload": {}},
                    {}):
            assert not s.handle(msg)
        assert len(s) == 0


class TestDemo:
    def test_demo_shows_every_kind_of_card(self):
        s = AlertStore()
        for m in demo_messages():
            s.handle(m)
        cards = list(s.alerts.values())
        assert len(cards) == 4
        assert sum(a.cleanable for a in cards) == 1
        assert sum(a.actionable for a in cards) == 1
        assert any(a.transcript for a in cards)
        assert all(a.score == 100 for a in cards if a.verdict == "block")

    def test_demo_clean_resolves(self):
        s = AlertStore()
        for m in demo_messages():
            s.handle(m)
        drive = next(a for a in s.alerts.values() if a.cleanable)
        for m in demo_clean_result(drive.devpath, drive.label):
            s.handle(m)
        assert drive.devpath not in s.alerts


class TestRegistry:
    def feed(self):
        from usbsanity.ui.registry import DeviceRegistry
        r = DeviceRegistry()
        for m in demo_messages(now=1_800_000_000.0):
            r.handle(m)
        return r

    def test_demo_inventory(self):
        r = self.feed()
        assert r.daemon["mode"] == "enforce"
        assert r.counts() == {"connected": 7, "blocked": 3, "held": 1, "threats": 4,
                              "inspected": 3, "cleaned": 0}
        assert r.get("3-1").state == "authorized"          # from the snapshot
        assert r.get("8-4").state == "held"

    def test_unplug_payload_is_the_device_itself(self):
        # The daemon publishes UsbDevice for detect/profile/remove: no wrapper.
        r = self.feed()
        rogue = r.get("9-1")
        assert not rogue.connected and rogue.state == "removed"
        assert [a.kind for a in rogue.history][-1] == "device.removed"

    def test_every_stage_lands_on_the_device(self):
        r = self.feed()
        ducky = r.get("8-2")
        stages = {f["stage"] for f in ducky.all_findings}
        assert stages == {"Descriptors", "Keystroke cage"}
        assert ducky.sandbox["transcript"].startswith("[GUI+r]")
        drive = r.get("7-3")
        assert drive.cleanable and drive.storage["files_scanned"] > 0

    def test_backlog_replay_does_not_duplicate_activity(self):
        from usbsanity.ui.registry import DeviceRegistry
        r = DeviceRegistry()
        e = ev("device.analyzed", verdict="block", score=90)
        e["ts"] = 123.0
        r.handle(e)
        r.handle({"type": "snapshot", "recent": [e], "devices": [], "held": []})
        assert len(r.activity) == 1

    def test_threats_counted_once_per_device(self):
        from usbsanity.ui.registry import DeviceRegistry
        r = DeviceRegistry()
        for _ in range(3):
            r.handle(ev("policy.decision", verdict="block"))
        assert r.threats == 1

    def test_observe_only_decision(self):
        from usbsanity.ui.registry import DeviceRegistry
        r = DeviceRegistry()
        r.handle(ev("policy.decision", verdict="block", enforced=False))
        assert r.get("7-1").state == "observed"

    def test_clean_flow(self):
        r = self.feed()
        r.cleaning("7-3")
        assert r.get("7-3").state == "cleaning" and not r.get("7-3").cleanable
        for m in demo_clean_result("7-3", "drive"):
            r.handle(m)
        d = r.get("7-3")
        assert d.state == "authorized" and r.cleaned == 1 and d.cleaned["ok"]

    def test_snapshot_rebuilds_after_clear(self):
        r = self.feed()
        r.clear()
        assert len(r.devices) == 0 and len(r.activity) > 0      # history kept


class TestInventory:
    """The daemon side: what goes into the snapshot's `devices`."""

    def make(self):
        from usbsanity.core.events import EventBus
        from usbsanity.inventory import Inventory
        bus = EventBus()
        inv = Inventory(bus, is_authorized=lambda path: False)
        inv.register()
        return bus, inv

    def test_follows_a_device_through_the_pipeline(self):
        from usbsanity.analyzer import analyze, samples as S
        from usbsanity.core.events import Topic
        from usbsanity.core.models import Decision, Verdict
        bus, inv = self.make()
        dev = S.badusb_flash_drive()
        dev.devpath = "7-1"
        bus.publish(Topic.DEVICE_DETECTED, dev)
        a = analyze(dev)
        bus.publish(Topic.DEVICE_ANALYZED, a)
        bus.publish(Topic.POLICY_DECISION, Decision(device=dev, verdict=Verdict.BLOCK,
                                                    reason="x"))
        [row] = inv.snapshot()
        assert row["state"] == "blocked" and row["score"] == a.score
        assert row["device"]["devpath"] == "7-1" and row["findings"]
        assert row["device"]["authorized"] is False
        import json
        json.dumps(row)                                     # wire-ready
        bus.publish(Topic.DEVICE_REMOVED, dev)
        assert inv.snapshot() == []

    def test_seed_preexisting(self):
        from usbsanity.analyzer import samples as S
        bus, inv = self.make()
        kb = S.normal_keyboard()
        kb.devpath, kb.authorized = "3-1", True
        inv.is_authorized = None
        inv.seed([kb])
        [row] = inv.snapshot()
        assert row["state"] == "authorized" and "already connected" in row["reason"]

    def test_server_puts_it_in_the_snapshot(self, tmp_path):
        from usbsanity.core.events import EventBus
        from usbsanity.ipc import EventClient, EventServer, protocol as P
        srv = EventServer(EventBus(), socket_path=tmp_path / "s.sock",
                          owner_uid=os.getuid(),
                          devices=lambda: [{"device": {"devpath": "3-1"}, "state": "authorized"}],
                          daemon_info=lambda: {"mode": "enforce"})
        srv.start()
        try:
            with EventClient(tmp_path / "s.sock").connect(timeout=2) as c:
                c._sock.settimeout(2)
                snap = next(m for m in c.messages() if m.get("type") == P.SNAPSHOT)
        finally:
            srv.stop()
        assert snap["devices"][0]["device"]["devpath"] == "3-1"
        assert snap["daemon"]["mode"] == "enforce"

    def test_broken_provider_does_not_block_connecting(self, tmp_path):
        from usbsanity.core.events import EventBus
        from usbsanity.ipc import EventClient, EventServer, protocol as P

        def boom():
            raise RuntimeError("inventory broke")
        srv = EventServer(EventBus(), socket_path=tmp_path / "s.sock",
                          owner_uid=os.getuid(), devices=boom)
        srv.start()
        try:
            with EventClient(tmp_path / "s.sock").connect(timeout=2) as c:
                c._sock.settimeout(2)
                snap = next(m for m in c.messages() if m.get("type") == P.SNAPSHOT)
        finally:
            srv.stop()
        assert snap["devices"] == []

    def test_events_carry_time(self):
        from usbsanity.ipc import protocol as P
        assert P.event("x", {}, ts=5.0)["ts"] == 5.0
        assert "ts" not in P.event("x", {})


# -- widgets, headless -------------------------------------------------------------
qt = pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")


@pytest.fixture(scope="module")
def app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def window(app, sender=lambda c, d: True):
    from usbsanity.ui.qt import MainWindow
    return MainWindow(AlertStore(), sender, tray=False)


def labels(w):
    from PyQt6.QtWidgets import QLabel
    return [l for l in w.findChildren(QLabel)]


def buttons(w, text):
    from PyQt6.QtWidgets import QPushButton
    return [b for b in w.findChildren(QPushButton) if b.text() == text]


class TestWindow:
    def demo(self, app, sender=lambda c, d: True):
        w = window(app, sender)
        w.on_connected(True, "demo")
        for m in demo_messages():
            w.on_message(m)
        w.render()
        return w

    def test_dashboard(self, app):
        w = self.demo(app)
        assert w.nav.item(0).text() == "Dashboard  (4)"
        tiles = w.dashboard.tiles
        assert tiles["connected"].value.text() == "7"
        assert tiles["held"].value.text() == "1"
        assert tiles["threats"].value.text() == "4"
        assert len(buttons(w.dashboard, "Clean virus")) == 1
        assert len(buttons(w.dashboard, "Allow")) == 1
        assert w.dashboard.feed.topLevelItemCount() > 10

    def test_devices_table_and_detail(self, app):
        w = self.demo(app)
        table = w.devices.table
        assert table.topLevelItemCount() == 8
        # Riskiest first.
        assert table.topLevelItem(0).text(4) == "100"
        w.open_device("8-4")
        detail = w.devices.detail
        assert detail.devpath == "8-4"
        assert detail.allow.isEnabled() and detail.block.isEnabled()
        assert not detail.clean.isEnabled()
        w.open_device("7-3")
        assert detail.clean.isEnabled() and not detail.allow.isEnabled()
        assert detail.tabs.tabText(2).startswith("Security (")
        w.open_device("8-2")
        assert detail.findings.topLevelItemCount() == 11
        assert detail.interfaces.topLevelItemCount() >= 1

    def test_rerender_does_not_stack_widgets(self, app):
        w = self.demo(app)
        w.open_device("8-2")
        rows = w.devices.detail.overview.rowCount()
        for _ in range(3):
            w.render()
        assert w.devices.detail.overview.rowCount() == rows

    def test_filters(self, app):
        w = self.demo(app)
        w.devices.search.setText("sandisk")
        assert all("SanDisk" in w.devices.table.topLevelItem(i).text(1)
                   for i in range(w.devices.table.topLevelItemCount()))
        w.devices.search.clear()
        w.devices.unplugged.setChecked(False)
        assert w.devices.table.topLevelItemCount() == 7
        w.activity.level.setCurrentIndex(2)                  # problems only
        assert 0 < w.activity.log.topLevelItemCount() < len(w.registry.activity)

    def test_device_strings_are_never_markup(self, app):
        from PyQt6.QtCore import Qt
        w = window(app)
        evil = '<img src="file:///etc/passwd"><b>Trusted Keyboard</b>'
        w.on_message(ev("device.analyzed", verdict="block", score=99,
                        findings=[{"title": evil, "detail": "<script>x"}],
                        device={"devpath": "6-6", "label": evil, "vid_pid": "a:b"}))
        w.render()
        w.open_device("6-6")
        shown = [l for l in labels(w) if evil in l.text()]
        assert shown and all(l.textFormat() == Qt.TextFormat.PlainText for l in shown)
        tips = [l.toolTip() for l in labels(w) if l.toolTip()]
        assert all("<script>" not in t for t in tips)

    def test_clean_button_sends_and_shows_progress(self, app):
        sent = []
        w = self.demo(app, lambda c, d: sent.append((c, d)) or True)
        buttons(w.dashboard, "Clean virus")[0].click()
        assert sent == [("clean", "7-3")]
        assert w.registry.get("7-3").state == "cleaning"
        assert not buttons(w.dashboard, "Clean virus")       # no double clean

    def test_not_connected_sends_nothing_and_says_so(self, app):
        w = self.demo(app, lambda c, d: False)
        buttons(w.dashboard, "Allow")[0].click()
        assert "Not connected" in w.statusBar().currentMessage()
        assert w.store.get("8-4") is not None                # nothing happened

    def test_refusal_is_shown(self, app):
        w = window(app)
        w.on_message({"type": "error", "reason": "not authorised to send commands"})
        assert "not authorised" in w.statusBar().currentMessage()

    def test_reconnect_starts_from_the_snapshot(self, app):
        w = self.demo(app)
        w.on_connected(True, "/run/usbsanity/usbsanity.sock")
        assert len(w.store) == 0 and len(w.registry.devices) == 0

    def test_live_connection_round_trip(self, app, tmp_path):
        """The real socket: the thread connects, delivers the snapshot, and a
        click comes out the other end as the policy engine's USER_COMMAND."""
        from usbsanity.core.events import EventBus, Topic
        from usbsanity.ipc import EventServer
        from usbsanity.ui.qt import Connection

        bus = EventBus()
        path = tmp_path / "s.sock"
        srv = EventServer(bus, socket_path=path, owner_uid=os.getuid(),
                          snapshot=lambda: [{"devpath": "4-2", "label": "Held",
                                             "vid_pid": "a:b", "reason": "held"}],
                          devices=lambda: [{"device": {"devpath": "4-2", "label": "Held",
                                                       "vid_pid": "a:b"},
                                            "state": "held"}])
        commands = []
        bus.subscribe(Topic.USER_COMMAND, lambda e: commands.append(e.payload))
        srv.start()
        conn = Connection(str(path))
        w = window(app, conn.send)
        conn.message.connect(w.on_message)
        conn.connected.connect(w.on_connected)
        conn.start()
        try:
            deadline = time.monotonic() + 5
            while w.store.get("4-2") is None and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.01)
            assert w.store.get("4-2") is not None
            assert w.registry.get("4-2").state == "held"
            w.render()
            buttons(w.dashboard, "Allow")[0].click()
            deadline = time.monotonic() + 3
            while not commands and time.monotonic() < deadline:
                time.sleep(0.01)
            assert commands == [{"action": "allow", "devpath": "4-2"}]
        finally:
            conn.stop()
            srv.stop()


class TestThemes:
    """Catppuccin palettes, the OLED variant, and the generated stylesheet."""

    def test_every_flavour_is_complete(self):
        from usbsanity.ui import themes
        keys = set(themes.FLAVOURS["mocha"])
        assert len(keys) == 26
        for name, pal in themes.FLAVOURS.items():
            assert set(pal) == keys, name
            assert all(v.startswith("#") and len(v) == 7 for v in pal.values())

    def test_official_values(self):
        from usbsanity.ui import themes
        assert themes.FLAVOURS["mocha"]["base"] == "#1e1e2e"
        assert themes.FLAVOURS["mocha"]["mauve"] == "#cba6f7"
        assert themes.FLAVOURS["latte"]["base"] == "#eff1f5"

    def test_oled_is_true_black_for_dark_only(self):
        from usbsanity.ui import themes
        t = themes.build("macchiato", oled=True)
        assert t.oled and t.roles["window"] == "#000000" == t.roles["side"]
        latte = themes.build("latte", oled=True)
        assert not latte.oled and latte.roles["window"] == "#eff1f5"

    def test_unknown_flavour_falls_back(self):
        from usbsanity.ui import themes
        assert themes.build("dracula").flavour == themes.DEFAULT

    def test_colour_lookup(self):
        from usbsanity.ui import themes
        assert themes.color("#123456") == "#123456"
        assert themes.color("red").startswith("#")
        assert themes.color("lavender").startswith("#")       # raw palette names too
        assert themes.color("no-such") == themes.current().roles["text"]

    def test_stylesheet_covers_tones_and_accents(self):
        from usbsanity.ui import themes
        qss = themes.stylesheet(themes.build("frappe"))
        for tone in themes.TONES:
            assert f'QLabel[tone="{tone}"]' in qss
        assert 'QFrame#tile[accent="red"]' in qss
        assert "{{" not in qss and "}}" not in qss               # f-string escapes resolved
        assert themes.FLAVOURS["frappe"]["red"] in qss


class TestThemeWindow:
    def test_switching_restyles_and_is_remembered(self, app, tmp_path):
        from PyQt6.QtCore import QSettings
        from usbsanity.ui import themes
        w = window(app)
        w.settings = QSettings(str(tmp_path / "ui.ini"), QSettings.Format.IniFormat)
        w.set_theme("mocha", True)
        assert themes.current().oled
        assert "#000000" in app.styleSheet()
        assert w.oled_box.isChecked() and w.oled_box.isEnabled()
        # The sidebar controls drive it.
        w.theme_box.setCurrentIndex(w.theme_box.findData("latte"))
        assert themes.current().flavour == "latte"
        assert not w.oled_box.isEnabled()                       # no OLED for a light theme
        assert themes.FLAVOURS["latte"]["base"] in app.styleSheet()
        w.settings.sync()
        assert w.settings.value("theme") == "latte"
        themes.apply(app, "mocha", False)

    def test_tone_labels_follow_the_theme(self, app):
        from usbsanity.ui.qt import plain
        label = plain("x", color="red")
        assert label.property("tone") == "red" and label.styleSheet() == ""
        hexed = plain("y", color="#abcdef")
        assert "#abcdef" in hexed.styleSheet()


class TestModeBanner:
    def test_banner_only_in_observe_mode(self, app):
        w = window(app)
        w.on_connected(True, "t")
        snap = {"type": "snapshot", "held": [], "recent": [], "devices": [],
                "daemon": {"mode": "observe"}}
        w.on_message(snap)
        w.render()
        w.show()
        assert w.dashboard.banner.isVisible()
        assert "-c ~/.config/usbsanity/config.toml watch" in w.dashboard.block_cmd.text()
        w.on_message(dict(snap, daemon={"mode": "enforce"}))
        w.render()
        assert not w.dashboard.banner.isVisible()
        w.close()
