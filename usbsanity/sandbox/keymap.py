"""evdev keycode -> character tables for a US layout.

Written out by hand rather than derived from the host's keymap, and that is
deliberate. A HID injector carries its *own* idea of the layout: it sends the
scancodes that spell its payload on a US keyboard, because that is what the
attack tooling generates. Decoding through the victim's active layout would
turn a legible payload into mojibake -- exactly the opposite of what a
forensic transcript is for.

If the host layout matters later (M9 replay), it belongs there, alongside the
raw codes, which is why `Keystroke` keeps the code as well as the character.
"""

from evdev import ecodes

# (evdev key name, unshifted, shifted)
_PRINTABLE: tuple[tuple[str, str, str], ...] = (
    ("KEY_1", "1", "!"), ("KEY_2", "2", "@"), ("KEY_3", "3", "#"),
    ("KEY_4", "4", "$"), ("KEY_5", "5", "%"), ("KEY_6", "6", "^"),
    ("KEY_7", "7", "&"), ("KEY_8", "8", "*"), ("KEY_9", "9", "("),
    ("KEY_0", "0", ")"),
    ("KEY_MINUS", "-", "_"), ("KEY_EQUAL", "=", "+"),
    ("KEY_Q", "q", "Q"), ("KEY_W", "w", "W"), ("KEY_E", "e", "E"),
    ("KEY_R", "r", "R"), ("KEY_T", "t", "T"), ("KEY_Y", "y", "Y"),
    ("KEY_U", "u", "U"), ("KEY_I", "i", "I"), ("KEY_O", "o", "O"),
    ("KEY_P", "p", "P"),
    ("KEY_LEFTBRACE", "[", "{"), ("KEY_RIGHTBRACE", "]", "}"),
    ("KEY_A", "a", "A"), ("KEY_S", "s", "S"), ("KEY_D", "d", "D"),
    ("KEY_F", "f", "F"), ("KEY_G", "g", "G"), ("KEY_H", "h", "H"),
    ("KEY_J", "j", "J"), ("KEY_K", "k", "K"), ("KEY_L", "l", "L"),
    ("KEY_SEMICOLON", ";", ":"), ("KEY_APOSTROPHE", "'", '"'),
    ("KEY_GRAVE", "`", "~"), ("KEY_BACKSLASH", "\\", "|"),
    ("KEY_Z", "z", "Z"), ("KEY_X", "x", "X"), ("KEY_C", "c", "C"),
    ("KEY_V", "v", "V"), ("KEY_B", "b", "B"), ("KEY_N", "n", "N"),
    ("KEY_M", "m", "M"),
    ("KEY_COMMA", ",", "<"), ("KEY_DOT", ".", ">"), ("KEY_SLASH", "/", "?"),
    ("KEY_SPACE", " ", " "),
    # Keypad. A surprising number of injectors use it, because typing a
    # character by its alt-code sidesteps layout differences entirely.
    ("KEY_KP0", "0", "0"), ("KEY_KP1", "1", "1"), ("KEY_KP2", "2", "2"),
    ("KEY_KP3", "3", "3"), ("KEY_KP4", "4", "4"), ("KEY_KP5", "5", "5"),
    ("KEY_KP6", "6", "6"), ("KEY_KP7", "7", "7"), ("KEY_KP8", "8", "8"),
    ("KEY_KP9", "9", "9"),
    ("KEY_KPASTERISK", "*", "*"), ("KEY_KPMINUS", "-", "-"),
    ("KEY_KPPLUS", "+", "+"), ("KEY_KPDOT", ".", "."),
    ("KEY_KPSLASH", "/", "/"),
)

# code -> (unshifted, shifted)
CHARS: dict[int, tuple[str, str]] = {
    getattr(ecodes, name): (low, high)
    for name, low, high in _PRINTABLE
    if hasattr(ecodes, name)
}

# Keys with no character but real meaning in a payload.
_NAMED: tuple[tuple[str, str], ...] = (
    ("KEY_ENTER", "ENTER"), ("KEY_KPENTER", "ENTER"),
    ("KEY_TAB", "TAB"), ("KEY_ESC", "ESC"),
    ("KEY_BACKSPACE", "BKSP"), ("KEY_DELETE", "DEL"),
    ("KEY_UP", "UP"), ("KEY_DOWN", "DOWN"),
    ("KEY_LEFT", "LEFT"), ("KEY_RIGHT", "RIGHT"),
    ("KEY_HOME", "HOME"), ("KEY_END", "END"),
    ("KEY_PAGEUP", "PGUP"), ("KEY_PAGEDOWN", "PGDN"),
    ("KEY_INSERT", "INS"), ("KEY_CAPSLOCK", "CAPS"),
    ("KEY_COMPOSE", "MENU"), ("KEY_SYSRQ", "PRTSC"),
    ("KEY_PAUSE", "PAUSE"), ("KEY_NUMLOCK", "NUMLK"),
    ("KEY_SCROLLLOCK", "SCRLK"),
)
NAMED: dict[int, str] = {
    getattr(ecodes, name): label
    for name, label in _NAMED
    if hasattr(ecodes, name)
}
for _n in range(1, 25):
    _key = f"KEY_F{_n}"
    if hasattr(ecodes, _key):
        NAMED[getattr(ecodes, _key)] = f"F{_n}"

# Modifiers, normalised so left and right report the same name: which physical
# shift a payload used is noise, that it held shift is the signal.
_MODIFIERS: tuple[tuple[str, str], ...] = (
    ("KEY_LEFTSHIFT", "SHIFT"), ("KEY_RIGHTSHIFT", "SHIFT"),
    ("KEY_LEFTCTRL", "CTRL"), ("KEY_RIGHTCTRL", "CTRL"),
    ("KEY_LEFTALT", "ALT"), ("KEY_RIGHTALT", "ALTGR"),
    ("KEY_LEFTMETA", "GUI"), ("KEY_RIGHTMETA", "GUI"),
)
MODIFIERS: dict[int, str] = {
    getattr(ecodes, name): label
    for name, label in _MODIFIERS
    if hasattr(ecodes, name)
}

# Stable order, so "GUI+SHIFT+r" never comes out as "SHIFT+GUI+r" and the
# intent rules can match on a fixed spelling.
MODIFIER_ORDER = ("CTRL", "ALT", "ALTGR", "SHIFT", "GUI")


def key_name(code: int) -> str:
    """The evdev symbolic name, for the forensic record."""
    name = ecodes.KEY.get(code, f"KEY_{code}")
    return name if isinstance(name, str) else str(name[0])


def order_modifiers(active: set[str]) -> tuple[str, ...]:
    return tuple(m for m in MODIFIER_ORDER if m in active)
