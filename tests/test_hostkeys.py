"""Tests for host-shortcut annotation.

Two things matter and are pinned here: a captured chord is normalised to the
exact spelling the cage records (or the lookup silently never hits), and the
feature works on any device -- the universal built-in table annotates the
common shortcuts with no host introspection at all, and each desktop backend
enriches it from that desktop's own config.
"""

import pytest

from usbsanity.core.models import HidReport, Keystroke
from usbsanity.sandbox import hostkeys as H
from usbsanity.sandbox.hid import assess


# -- normalisation ----------------------------------------------------------
class TestChord:
    def test_matches_decode_spelling(self):
        assert H.make_chord({"GUI"}, "R") == "GUI+r"
        assert H.make_chord({"CTRL", "ALT"}, "T") == "CTRL+ALT+t"
        assert H.make_chord({"GUI"}, "Return") == "GUI+ENTER"

    def test_modifier_order_is_canonical(self):
        # order_modifiers puts SHIFT before GUI, whatever order they arrive in.
        assert H.make_chord({"GUI", "SHIFT"}, "Return") == "SHIFT+GUI+ENTER"

    def test_a_bare_letter_is_text_not_a_shortcut(self):
        assert H.make_chord(set(), "a") is None

    def test_a_named_key_alone_is_a_chord(self):
        assert H.make_chord(set(), "Print") == "PRTSC"


# -- the universal table ----------------------------------------------------
class TestBuiltin:
    def test_covers_the_classics(self):
        b = H.builtin_shortcuts()
        assert b["GUI+r"].source == "common"
        assert "CTRL+ALT+F1" in b          # a VT switch
        assert "ALT+F4" in b


# -- backend parsers --------------------------------------------------------
class TestHyprland:
    def test_modmask_and_dispatcher(self):
        text = """[
          {"modmask": 64, "key": "R", "dispatcher": "exec", "arg": "kitty",
           "mouse": false},
          {"modmask": 12, "key": "T", "dispatcher": "exec", "arg": "foot",
           "mouse": false},
          {"modmask": 64, "key": "F", "dispatcher": "__lua", "arg": "5",
           "mouse": false},
          {"modmask": 64, "key": "mouse:272", "dispatcher": "movewindow",
           "arg": "", "mouse": true}
        ]"""
        out = H.parse_hyprland(text)
        assert out["GUI+r"].action == "exec kitty"
        assert out["GUI+r"].source == "hyprland"
        assert out["CTRL+ALT+t"].action == "exec foot"
        assert out["GUI+f"].action == "a custom action"   # __lua
        assert all(not c.startswith("mouse") for c in out)

    def test_garbage_is_not_fatal(self):
        assert H.parse_hyprland("not json") == {}


class TestGnome:
    def test_keybinding_values(self):
        text = (
            "org.gnome.desktop.wm.keybindings close ['<Super>q']\n"
            "org.gnome.desktop.wm.keybindings switch-applications ['<Alt>Tab']\n"
            "org.gnome.desktop.wm.keybindings maximize @as []\n"
        )
        out = H.parse_gnome(text)
        assert out["GUI+q"].action == "close"
        assert out["ALT+TAB"].action == "switch applications"
        assert all("maximize" != s.action for s in out.values())


class TestKde:
    def test_ini_entries(self):
        text = (
            "[kwin]\n"
            "Window Close=Alt+F4,Alt+F4,Close Window\n"
            "Overview=Meta+W,none,Toggle Overview\n"
        )
        out = H.parse_kde(text)
        assert out["ALT+F4"].action == "Close Window"
        assert out["GUI+w"].action == "Toggle Overview"


class TestSwayI3:
    def test_bindsym(self):
        text = (
            "bindsym $mod+Return exec kitty\n"
            "bindsym --release Mod1+Shift+q kill\n"
            "# a comment\n"
            "bindsym Mod4+d exec wofi\n"
        )
        out = H.parse_sway_i3(text, source="sway")
        assert out["GUI+ENTER"].action == "exec kitty"
        assert out["GUI+d"].action == "exec wofi"
        assert out["ALT+SHIFT+q"].action == "kill"   # canonical modifier order


# -- assembly ---------------------------------------------------------------
class TestLoad:
    def test_host_bindings_win_over_builtin(self):
        run = lambda argv: ('[{"modmask":64,"key":"R","dispatcher":"exec",'
                            '"arg":"kitty","mouse":false}]'
                            if argv[:2] == ["hyprctl", "binds"] else "")
        table = H.load(desktop="hyprland", run=run)
        assert table["GUI+r"].action == "exec kitty"      # host, not builtin
        assert table["GUI+r"].source == "hyprland"
        assert table["ALT+F4"].source == "common"         # builtin still there

    def test_probes_backends_when_desktop_unknown(self):
        # Root daemon has no desktop env; load must try backends and keep the
        # one that answers.
        run = lambda argv: ('[{"modmask":64,"key":"Q","dispatcher":"exec",'
                            '"arg":"wofi","mouse":false}]'
                            if argv[0] == "hyprctl" else "")
        table = H.load(desktop="", run=run)
        assert table["GUI+q"].action == "exec wofi"

    def test_unreadable_host_degrades_to_builtin(self):
        table = H.load(desktop="hyprland", run=lambda argv: "")
        assert table["GUI+r"].source == "common"           # still works


# -- matching against a capture --------------------------------------------
class TestMatch:
    def test_only_chords_match_and_dedup(self):
        keys = [
            Keystroke(code=1, name="KEY_R", offset=0.0, char="", label="GUI+r"),
            Keystroke(code=2, name="KEY_A", offset=0.1, char="a", label="a"),
            Keystroke(code=3, name="KEY_R", offset=0.2, char="", label="GUI+r"),
            Keystroke(code=4, name="KEY_X", offset=0.3, char="", label="GUI+z"),
        ]
        hits = H.match(keys, H.builtin_shortcuts())
        chords = [s.chord for s in hits]
        assert chords == ["GUI+r"]      # text skipped, dedup'd, unknown dropped


class TestAssessIntegration:
    def test_assess_annotates_without_touching_the_verdict(self):
        from usbsanity.analyzer import samples as S
        from usbsanity.sandbox import payloads as P

        dev = S.rubber_ducky()
        report = HidReport(device=dev, keystrokes=P.windows_ducky())
        before = assess(HidReport(device=dev, keystrokes=P.windows_ducky()), 400.0)
        after = assess(report, 400.0)

        # The Windows Ducky opens the Run dialog, so that shortcut is annotated,
        assert any(s.chord == "GUI+r" for s in after.shortcuts)
        # and the verdict/score is identical with or without the annotation.
        assert after.verdict == before.verdict
        assert after.score == before.score
        assert {f.id for f in after.findings} == {f.id for f in before.findings}
