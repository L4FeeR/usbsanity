"""What a keystroke chord *does* on this machine.

When the cage records a payload pressing `GUI+r` or `CTRL+ALT+t`, the raw keys
are only half the story -- the other half is "and that opens the Run dialog",
or "and that launches *your* terminal". This module supplies that half, so a
captured chord can be shown with its meaning rather than as bare key names.

There is no single place Linux keeps "the shortcuts", so this is deliberately
two layers:

  1. BUILTIN -- a universal table of chords whose meaning is the same on
     essentially any system: the Windows Run dialog, the virtual-terminal
     switches, close-window, screenshot. These need no introspection and work
     on any device, which is the point: an injector relies on exactly these
     being universal.

  2. the host's own bindings -- read from whatever desktop is actually
     running (Hyprland, GNOME, KDE, sway, i3). These say what a chord does on
     *this* machine specifically -- `GUI+Return` launching kitty -- and so
     catch a payload tailored to, or simply effective against, this host.

Everything is normalised to the exact chord spelling `decoder.decode()`
produces (modifiers in `MODIFIER_ORDER`, the base key lower-cased), so a lookup
is a plain dict hit against a recorded keystroke's label.

This is annotation, not judgement: nothing here changes a risk score. What a
chord *is* feeds the analyzer's existing hotkey rules; what it *does on this
box* is shown to the person so they understand what they are allowing.
"""

import json
import os
import pwd
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ..core.log import get_logger
from .keymap import order_modifiers

log = get_logger("sandbox.hostkeys")

Runner = Callable[[list[str]], str]


@dataclass(slots=True, frozen=True)
class Shortcut:
    """One chord and what it does, with where that knowledge came from."""

    chord: str              # "GUI+r", spelled as decoder.decode() spells it
    action: str             # "opens the Run dialog", "exec kitty"
    source: str             # "common" | "hyprland" | "gnome" | "kde" | "sway" | "i3"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Layer 1: the universal table. True on (almost) any system, so it needs no
# introspection and is what makes this work on a device we cannot read.
# Keyed exactly as decode() renders a chord: modifiers in MODIFIER_ORDER
# (CTRL, ALT, ALTGR, SHIFT, GUI), base key lower-cased.
# ---------------------------------------------------------------------------
BUILTIN: dict[str, str] = {
    "GUI+r": "opens the Windows Run dialog",
    "GUI+e": "opens the file manager / Explorer",
    "GUI+d": "shows the desktop",
    "GUI+l": "locks the screen",
    "GUI+t": "opens a terminal (Hyprland, KDE and others)",
    "GUI+ENTER": "opens a terminal (tiling window managers)",
    "SHIFT+GUI+ENTER": "opens an elevated / alternate terminal",
    "CTRL+ALT+t": "opens a terminal (GNOME and others)",
    "ALT+F2": "opens the run-command dialog (KDE, GNOME classic)",
    "ALT+F4": "closes the active window",
    "ALT+TAB": "switches windows",
    "ALT+F9": "minimises the window, to hide what follows",
    "CTRL+ALT+DEL": "secure attention / logout / Task Manager",
    "CTRL+SHIFT+ESC": "opens the Task Manager (Windows)",
    "PRTSC": "takes a screenshot",
    "ENTER": "executes the line",
    "CTRL+c": "interrupts the running command",
}
# The virtual-terminal switches: CTRL+ALT+F1..F7 drop to a text console, a
# classic way to escape the graphical session.
for _vt in range(1, 8):
    BUILTIN[f"CTRL+ALT+F{_vt}"] = f"switches to virtual terminal {_vt}"


def builtin_shortcuts() -> dict[str, Shortcut]:
    return {c: Shortcut(c, a, "common") for c, a in BUILTIN.items()}


# ---------------------------------------------------------------------------
# Normalisation: every backend names modifiers and keys differently; map them
# all onto the one spelling decode() uses, or the lookups never hit.
# ---------------------------------------------------------------------------
_MOD_ALIASES: dict[str, str] = {
    "super": "GUI", "meta": "GUI", "mod4": "GUI", "logo": "GUI",
    "win": "GUI", "cmd": "GUI", "$mod": "GUI", "hyper": "GUI",
    "ctrl": "CTRL", "control": "CTRL", "primary": "CTRL",
    "alt": "ALT", "mod1": "ALT",
    "shift": "SHIFT",
    "altgr": "ALTGR", "mod5": "ALTGR", "iso_level3_shift": "ALTGR",
}

# Hyprland reports modifiers as a bitmask.
_HYPR_MODMASK: tuple[tuple[int, str], ...] = (
    (1, "SHIFT"), (4, "CTRL"), (8, "ALT"), (64, "GUI"), (128, "ALTGR"),
)

# Source key spelling -> the label decode() emits for that key.
_KEY_LABELS: dict[str, str] = {
    "return": "ENTER", "kp_enter": "ENTER", "enter": "ENTER", "kpenter": "ENTER",
    "space": " ", "tab": "TAB", "escape": "ESC", "esc": "ESC",
    "delete": "DEL", "del": "DEL", "backspace": "BKSP", "insert": "INS",
    "home": "HOME", "end": "END", "prior": "PGUP", "pageup": "PGUP",
    "next": "PGDN", "pagedown": "PGDN", "up": "UP", "down": "DOWN",
    "left": "LEFT", "right": "RIGHT", "print": "PRTSC", "sysrq": "PRTSC",
    "comma": ",", "period": ".", "dot": ".", "slash": "/", "minus": "-",
    "equal": "=", "semicolon": ";", "apostrophe": "'", "grave": "`",
}


def _key_label(name: str) -> str:
    """Map one key name onto decode()'s label for it."""
    raw = name.strip()
    low = raw.lower()
    if low in _KEY_LABELS:
        return _KEY_LABELS[low]
    if len(low) == 2 and low[0] == "f" and low[1:].isdigit():
        return "F" + low[1:]
    if len(low) == 3 and low[0] == "f" and low[1:].isdigit():   # F10..F24
        return "F" + low[1:]
    if len(raw) == 1:
        return raw.lower()
    return raw


def make_chord(mods: set[str], key: str) -> str | None:
    """Assemble a canonical chord, or None if it would not be a chord decode()
    recognises (a bare letter is typed text, not a shortcut)."""
    label = _key_label(key)
    if not label:
        return None
    ordered = order_modifiers(mods)
    commanding = bool(mods & {"CTRL", "ALT", "GUI", "ALTGR"})
    is_named = label.isupper() and len(label) > 1 or label in {",", ".", "/"}
    # A plain character with no command modifier is text, and decode() records
    # it as such -- there is nothing to annotate.
    if not commanding and not is_named:
        return None
    return "+".join((*ordered, label))


def _norm_mods(tokens: list[str]) -> set[str]:
    out: set[str] = set()
    for t in tokens:
        name = _MOD_ALIASES.get(t.strip().lower())
        if name:
            out.add(name)
    return out


# ---------------------------------------------------------------------------
# Backend parsers. Each takes the raw output of one tool and returns
# {chord: Shortcut}. Pure and defensive: a line it cannot read is skipped, and
# a tool that is not there simply yields nothing.
# ---------------------------------------------------------------------------
def parse_hyprland(text: str) -> dict[str, Shortcut]:
    """`hyprctl binds -j` -> shortcuts. modmask + key + dispatcher + arg."""
    out: dict[str, Shortcut] = {}
    try:
        binds = json.loads(text)
    except (ValueError, TypeError):
        return out
    for b in binds if isinstance(binds, list) else []:
        if not isinstance(b, dict) or b.get("mouse"):
            continue
        key = str(b.get("key", ""))
        if not key:
            continue
        mask = int(b.get("modmask", 0) or 0)
        mods = {name for bit, name in _HYPR_MODMASK if mask & bit}
        chord = make_chord(mods, key)
        if chord is None:
            continue
        dispatcher = str(b.get("dispatcher", "")).strip()
        arg = str(b.get("arg", "")).strip()
        action = (f"{dispatcher} {arg}".strip() if dispatcher != "__lua"
                  else "a custom action")
        out.setdefault(chord, Shortcut(chord, action or "a bound action", "hyprland"))
    return out


def parse_gnome(text: str) -> dict[str, Shortcut]:
    """`gsettings list-recursively ...` -> shortcuts.

    Lines look like:  schema.path  key-name  ['<Super>Return', '<Primary>q']
    """
    out: dict[str, Shortcut] = {}
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        action, value = parts[1], parts[2].strip()
        if not (value.startswith("[") or value.startswith("'") or value.startswith('"')):
            continue
        for binding in _gnome_bindings(value):
            chord = _parse_bracket_chord(binding)
            if chord:
                out.setdefault(chord, Shortcut(chord, action.replace("-", " "),
                                               "gnome"))
    return out


def _gnome_bindings(value: str) -> list[str]:
    """Pull the binding strings out of a gsettings value like `['<Super>q']`."""
    try:
        import ast
        parsed = ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return [value.strip("'\"")] if value not in ("@as []", "[]") else []
    if isinstance(parsed, str):
        return [parsed]
    if isinstance(parsed, (list, tuple)):
        return [str(x) for x in parsed]
    return []


def _parse_bracket_chord(binding: str) -> str | None:
    """`<Super><Shift>Return` or `<Primary>q` -> a canonical chord."""
    import re
    mods = _norm_mods(re.findall(r"<([^>]+)>", binding))
    key = re.sub(r"<[^>]+>", "", binding).strip()
    return make_chord(mods, key) if key else None


def parse_kde(text: str) -> dict[str, Shortcut]:
    """`kglobalshortcutsrc` (ini) -> shortcuts.

    Entries look like:  activate widget=Meta+Return,none,Open Terminal
    where the first comma field is the active binding.
    """
    out: dict[str, Shortcut] = {}
    component = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            component = line.strip("[]").split("][")[0]
            continue
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        binding = value.split(",", 1)[0].strip()
        if not binding or binding.lower() in ("none", ""):
            continue
        # A description after the last comma is friendlier than the raw name.
        label = value.rsplit(",", 1)[-1].strip() or name.strip()
        for combo in binding.split("\t"):          # KDE can list several
            chord = _parse_plus_chord(combo)
            if chord:
                out.setdefault(chord, Shortcut(chord, label, "kde"))
    return out


def parse_sway_i3(text: str, source: str = "sway") -> dict[str, Shortcut]:
    """sway/i3 config -> shortcuts. `bindsym [flags] Mod4+Return exec kitty`."""
    out: dict[str, Shortcut] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("bindsym") and not line.startswith("bindcode"):
            continue
        toks = line.split()
        i = 1
        while i < len(toks) and toks[i].startswith("--"):   # --release etc.
            i += 1
        if i >= len(toks):
            continue
        chord = _parse_plus_chord(toks[i])
        if chord:
            action = " ".join(toks[i + 1:]).strip() or "a bound action"
            out.setdefault(chord, Shortcut(chord, action, source))
    return out


def _parse_plus_chord(combo: str) -> str | None:
    """`Mod4+Shift+Return` / `Meta+Return` -> a canonical chord."""
    parts = [p for p in combo.replace("-", "+").split("+") if p]
    if not parts:
        return None
    key = parts[-1]
    mods = _norm_mods(parts[:-1])
    return make_chord(mods, key)


# ---------------------------------------------------------------------------
# Detection and collection.
# ---------------------------------------------------------------------------
def detect_desktop() -> str:
    """A lower-case name for the running desktop, from the environment."""
    xdg = (os.environ.get("XDG_CURRENT_DESKTOP", "")
           + ":" + os.environ.get("XDG_SESSION_DESKTOP", "")).lower()
    if "hyprland" in xdg or os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return "hyprland"
    if "sway" in xdg:
        return "sway"
    if "gnome" in xdg:
        return "gnome"
    if "kde" in xdg or "plasma" in xdg:
        return "kde"
    if "i3" in xdg:
        return "i3"
    return ""


def make_runner(uid: int | None = None) -> Runner:
    """A query runner that executes as the session user `uid`.

    The daemon runs as root with no session environment of its own, so to read
    the operator's bindings it must drop to their uid and reconstruct enough of
    their session (runtime dir, D-Bus address, and the Hyprland instance
    signature) for `hyprctl`/`gsettings` to find their sockets. `uid=None`
    means run as whoever we already are -- the right thing for a UI or a plain
    user invocation; `usbsanity cage` under sudo passes `SUDO_UID`.
    """
    def run(argv: list[str]) -> str:
        if shutil.which(argv[0]) is None and argv[0] != "cat":
            return ""
        env = dict(os.environ)
        kwargs: dict[str, Any] = {}
        if uid is not None and os.geteuid() == 0 and uid != 0:
            try:
                entry = pwd.getpwuid(uid)
            except KeyError:
                return ""
            runtime = f"/run/user/{uid}"
            env.update({
                "XDG_RUNTIME_DIR": runtime, "HOME": entry.pw_dir,
                "USER": entry.pw_name, "LOGNAME": entry.pw_name,
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
            })
            sig = _hypr_signature(runtime)
            if sig:
                env["HYPRLAND_INSTANCE_SIGNATURE"] = sig
            kwargs = {"user": uid, "group": entry.pw_gid,
                      "extra_groups": os.getgrouplist(entry.pw_name, entry.pw_gid)}
        try:
            result = subprocess.run(argv, capture_output=True, text=True,
                                    timeout=5, check=False, env=env, **kwargs)
        except (OSError, subprocess.SubprocessError):
            return ""
        return result.stdout if result.returncode == 0 else ""

    return run


def _default_uid() -> int | None:
    """Who to read bindings as when the caller did not say: the sudo invoker
    if we are root under sudo, otherwise nobody special (run as ourselves)."""
    sudo_uid = os.environ.get("SUDO_UID")
    if os.geteuid() == 0 and sudo_uid and sudo_uid.isdigit():
        return int(sudo_uid)
    return None


def _hypr_signature(runtime_dir: str) -> str:
    """The live Hyprland instance signature under a user's runtime dir, if any.

    hyprctl finds its socket from this; reconstructed here because root does
    not inherit the user's environment.
    """
    from pathlib import Path
    hypr = Path(runtime_dir) / "hypr"
    try:
        dirs = [d for d in hypr.iterdir() if d.is_dir()]
    except OSError:
        return ""
    if not dirs:
        return ""
    newest = max(dirs, key=lambda d: d.stat().st_mtime)
    return newest.name


def load(desktop: str | None = None, run: Runner | None = None,
         uid: int | None = None) -> dict[str, Shortcut]:
    """The full chord->meaning table: the universal set, plus this host's own
    bindings where they can be read. Never raises; worst case is the builtin
    table alone, which still works on any device.

    `uid` is the session user whose bindings to read (the daemon passes the
    logged-in user's); `run` overrides the whole mechanism, mostly for tests.
    """
    table = builtin_shortcuts()
    name = detect_desktop() if desktop is None else desktop
    runner = run or make_runner(uid if uid is not None else _default_uid())

    # Detection reads the environment, which the root daemon does not share
    # with the user's session. So when we cannot tell, probe each backend and
    # keep the first that answers -- env-independent, and correct wherever the
    # user actually is.
    candidates = [name] if name else ["hyprland", "gnome", "kde", "sway", "i3"]
    host: dict[str, Shortcut] = {}
    for candidate in candidates:
        host = _collect_host(candidate, runner)
        if host:
            name = candidate
            break

    # Host bindings win: on this machine, what the user configured is the truth.
    table.update(host)
    if host:
        log.info("loaded %d host keybinding(s) from %s", len(host), name)
    return table


def _collect_host(name: str, run: Runner) -> dict[str, Shortcut]:
    if name == "hyprland":
        return parse_hyprland(run(["hyprctl", "binds", "-j"]))
    if name == "gnome":
        merged: dict[str, Shortcut] = {}
        for schema in ("org.gnome.desktop.wm.keybindings",
                       "org.gnome.settings-daemon.plugins.media-keys"):
            merged.update(parse_gnome(run(["gsettings", "list-recursively", schema])))
        return merged
    if name == "kde":
        return parse_kde(run(["cat",
                              os.path.expanduser("~/.config/kglobalshortcutsrc")]))
    if name in ("sway", "i3"):
        cfg = os.path.expanduser(f"~/.config/{name}/config")
        return parse_sway_i3(run(["cat", cfg]), source=name)
    return {}


def match(keystrokes: list[Any], table: dict[str, Shortcut]) -> list[Shortcut]:
    """The shortcuts a captured payload actually pressed, in order, de-duplicated.

    A keystroke carries the chord decode() built as its `label`; a plain
    character has an empty label-as-chord (its `char` is set instead), so text
    never matches here -- only real chords do.
    """
    seen: set[str] = set()
    hits: list[Shortcut] = []
    for k in keystrokes:
        label = getattr(k, "label", "")
        char = getattr(k, "char", "")
        if char or not label or label in seen:
            continue
        shortcut = table.get(label)
        if shortcut is not None:
            seen.add(label)
            hits.append(shortcut)
    return hits
