"""Catppuccin themes for the window, with an OLED (true black) option.

All four Catppuccin flavours -- Mocha, Macchiato, Frappé (dark) and Latte
(light) -- with the official palette values. The OLED switch turns a dark
flavour's backgrounds pure black, which looks right on OLED panels and saves
power there; it does not apply to Latte.

Widgets never hold a colour of their own. They name a role ("red", "muted",
"card") and look it up here, or carry a `tone` / `accent` property that the
generated stylesheet colours. So switching theme is one `apply()`: the
stylesheet and palette change and everything follows, without rebuilding
the window.

Pure Python apart from `apply`, so the palettes and the stylesheet are tested
without a display.
"""

from __future__ import annotations

from dataclasses import dataclass

# Official Catppuccin palettes: https://github.com/catppuccin/catppuccin
FLAVOURS: dict[str, dict[str, str]] = {
    "mocha": {
        "rosewater": "#f5e0dc", "flamingo": "#f2cdcd", "pink": "#f5c2e7", "mauve": "#cba6f7",
        "red": "#f38ba8", "maroon": "#eba0ac", "peach": "#fab387", "yellow": "#f9e2af",
        "green": "#a6e3a1", "teal": "#94e2d5", "sky": "#89dceb", "sapphire": "#74c7ec",
        "blue": "#89b4fa", "lavender": "#b4befe", "text": "#cdd6f4", "subtext1": "#bac2de",
        "subtext0": "#a6adc8", "overlay2": "#9399b2", "overlay1": "#7f849c",
        "overlay0": "#6c7086", "surface2": "#585b70", "surface1": "#45475a",
        "surface0": "#313244", "base": "#1e1e2e", "mantle": "#181825", "crust": "#11111b",
    },
    "macchiato": {
        "rosewater": "#f4dbd6", "flamingo": "#f0c6c6", "pink": "#f5bde6", "mauve": "#c6a0f6",
        "red": "#ed8796", "maroon": "#ee99a0", "peach": "#f5a97f", "yellow": "#eed49f",
        "green": "#a6da95", "teal": "#8bd5ca", "sky": "#91d7e3", "sapphire": "#7dc4e4",
        "blue": "#8aadf4", "lavender": "#b7bdf8", "text": "#cad3f5", "subtext1": "#b8c0e0",
        "subtext0": "#a5adcb", "overlay2": "#939ab7", "overlay1": "#8087a2",
        "overlay0": "#6e738d", "surface2": "#5b6078", "surface1": "#494d64",
        "surface0": "#363a4f", "base": "#24273a", "mantle": "#1e2030", "crust": "#181926",
    },
    "frappe": {
        "rosewater": "#f2d5cf", "flamingo": "#eebebe", "pink": "#f4b8e4", "mauve": "#ca9ee6",
        "red": "#e78284", "maroon": "#ea999c", "peach": "#ef9f76", "yellow": "#e5c890",
        "green": "#a6d189", "teal": "#81c8be", "sky": "#99d1db", "sapphire": "#85c1dc",
        "blue": "#8caaee", "lavender": "#babbf1", "text": "#c6d0f5", "subtext1": "#b5bfe2",
        "subtext0": "#a5adce", "overlay2": "#949cbb", "overlay1": "#838ba7",
        "overlay0": "#737994", "surface2": "#626880", "surface1": "#51576d",
        "surface0": "#414559", "base": "#303446", "mantle": "#292c3c", "crust": "#232634",
    },
    "latte": {
        "rosewater": "#dc8a78", "flamingo": "#dd7878", "pink": "#ea76cb", "mauve": "#8839ef",
        "red": "#d20f39", "maroon": "#e64553", "peach": "#fe640b", "yellow": "#df8e1d",
        "green": "#40a02b", "teal": "#179299", "sky": "#04a5e5", "sapphire": "#209fb5",
        "blue": "#1e66f5", "lavender": "#7287fd", "text": "#4c4f69", "subtext1": "#5c5f77",
        "subtext0": "#6c6f85", "overlay2": "#7c7f93", "overlay1": "#8c8fa1",
        "overlay0": "#9ca0b0", "surface2": "#acb0be", "surface1": "#bcc0cc",
        "surface0": "#ccd0da", "base": "#eff1f5", "mantle": "#e6e9ef", "crust": "#dce0e8",
    },
}
FLAVOUR_NAMES = {"mocha": "Mocha", "macchiato": "Macchiato", "frappe": "Frappé",
                 "latte": "Latte"}
DARK = {"mocha", "macchiato", "frappe"}
DEFAULT = "mocha"

# Status colours by meaning, mapped onto Catppuccin names.
TONES = ("red", "amber", "green", "blue", "purple", "grey", "muted", "text", "accent")


@dataclass(frozen=True, slots=True)
class Theme:
    flavour: str
    oled: bool
    roles: dict

    @property
    def dark(self) -> bool:
        return self.flavour in DARK

    @property
    def label(self) -> str:
        return f"Catppuccin {FLAVOUR_NAMES[self.flavour]}" + (" · OLED" if self.oled else "")


def build(flavour: str = DEFAULT, oled: bool = False) -> Theme:
    """The roles a widget can ask for, resolved for one flavour."""
    flavour = flavour if flavour in FLAVOURS else DEFAULT
    oled = oled and flavour in DARK
    p = FLAVOURS[flavour]
    roles = {
        # surfaces
        "window": p["base"], "side": p["mantle"], "card": p["mantle"],
        "card_hover": p["surface0"], "border": p["surface0"], "input": p["surface0"],
        "raised": p["surface1"], "selection": p["surface1"],
        # text
        "text": p["text"], "sub": p["subtext0"], "muted": p["overlay1"],
        "on_accent": p["crust"] if flavour in DARK else p["base"],
        # meaning
        "accent": p["mauve"], "red": p["red"], "amber": p["peach"], "green": p["green"],
        "blue": p["blue"], "purple": p["mauve"], "grey": p["overlay1"],
        "yellow": p["yellow"], "teal": p["teal"],
    }
    if oled:
        roles.update({"window": "#000000", "side": "#000000", "card": "#0a0a0f",
                      "card_hover": "#14141c", "border": "#1c1c26", "input": "#101016",
                      "raised": "#1c1c26", "selection": "#242432", "on_accent": "#000000"})
    roles.update(_raw=p)
    return Theme(flavour=flavour, oled=oled, roles=roles)


_current: Theme = build()


def current() -> Theme:
    return _current


def color(name: str) -> str:
    """A role or palette name -> hex. Hex passes through unchanged."""
    if not name:
        return _current.roles["text"]
    if name.startswith("#"):
        return name
    if name in _current.roles:
        return _current.roles[name]
    return _current.roles["_raw"].get(name, _current.roles["text"])


def stylesheet(theme: Theme) -> str:
    """The whole look, generated from one theme."""
    r = theme.roles
    tones = "\n".join(
        f'QLabel[tone="{t}"] {{ color: {r[t] if t in r else r["text"]}; }}' for t in TONES)
    accents = "\n".join(
        f'QFrame#tile[accent="{t}"], QFrame#row[accent="{t}"] '
        f'{{ border-left: 4px solid {r[t]}; }}'
        for t in ("red", "amber", "green", "blue", "purple", "grey"))
    return f"""
* {{ outline: none; }}
QWidget {{ color: {r['text']}; }}
QMainWindow, QWidget#page, QStackedWidget, QScrollArea, QScrollArea > QWidget > QWidget
    {{ background: {r['window']}; }}
QWidget#side {{ background: {r['side']}; border-right: 1px solid {r['border']}; }}
QLabel {{ background: transparent; }}
QLabel#h1 {{ font-size: 18pt; font-weight: 700; }}
QLabel#brand {{ font-size: 13pt; font-weight: 700; }}
{tones}

QListWidget#nav {{ background: transparent; border: none; padding: 4px 10px; }}
QListWidget#nav::item {{ color: {r['sub']}; padding: 9px 12px; margin: 2px 0;
    border-radius: 8px; }}
QListWidget#nav::item:hover {{ background: {r['card_hover']}; color: {r['text']}; }}
QListWidget#nav::item:selected {{ background: {r['selection']}; color: {r['text']};
    border-left: 3px solid {r['accent']}; }}

QFrame#tile, QFrame#row {{ background: {r['card']}; border: 1px solid {r['border']};
    border-radius: 12px; }}
QFrame#row:hover {{ background: {r['card_hover']}; }}
{accents}
QLabel#tileValue {{ font-size: 24pt; font-weight: 700; }}

QGroupBox {{ background: {r['card']}; border: 1px solid {r['border']}; border-radius: 12px;
    margin-top: 22px; padding: 12px 10px 10px 10px; font-weight: 600; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 4px; top: 0px; padding: 0 4px;
    color: {r['sub']}; }}

QPushButton {{ background: {r['input']}; color: {r['text']}; border: 1px solid {r['border']};
    border-radius: 8px; padding: 6px 14px; font-weight: 600; }}
QPushButton:hover {{ background: {r['raised']}; }}
QPushButton:pressed {{ background: {r['selection']}; }}
QPushButton:disabled {{ color: {r['muted']}; background: transparent;
    border-color: {r['border']}; }}
QPushButton[kind="primary"] {{ background: {r['green']}; color: {r['on_accent']};
    border: none; }}
QPushButton[kind="danger"] {{ background: {r['red']}; color: {r['on_accent']}; border: none; }}
QPushButton[kind="warn"] {{ background: {r['amber']}; color: {r['on_accent']}; border: none; }}
QPushButton[kind="primary"]:hover, QPushButton[kind="danger"]:hover,
QPushButton[kind="warn"]:hover {{ border: 2px solid {r['text']}; }}
QPushButton[kind="primary"]:disabled, QPushButton[kind="danger"]:disabled,
QPushButton[kind="warn"]:disabled {{ background: {r['input']}; color: {r['muted']}; }}

QLineEdit, QComboBox {{ background: {r['input']}; border: 1px solid {r['border']};
    border-radius: 8px; padding: 5px 9px; selection-background-color: {r['accent']};
    selection-color: {r['on_accent']}; }}
QLineEdit:focus, QComboBox:focus {{ border: 1px solid {r['accent']}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {r['card']}; border: 1px solid {r['border']};
    selection-background-color: {r['selection']}; padding: 4px; }}

QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator {{ width: 34px; height: 18px; border-radius: 9px;
    background: {r['raised']}; border: 1px solid {r['border']}; }}
QCheckBox::indicator:checked {{ background: {r['accent']}; border: 1px solid {r['accent']}; }}
QCheckBox::indicator:disabled {{ background: {r['input']}; }}

QTreeWidget, QPlainTextEdit {{ background: {r['card']}; border: 1px solid {r['border']};
    border-radius: 10px; alternate-background-color: {r['window']};
    selection-background-color: {r['selection']}; selection-color: {r['text']}; }}
QTreeWidget::item {{ padding: 4px 2px; border: none; }}
QTreeWidget::item:selected {{ background: {r['selection']}; color: {r['text']}; }}
QTreeWidget::item:hover {{ background: {r['card_hover']}; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{ background: {r['card']}; color: {r['sub']}; border: none;
    border-bottom: 1px solid {r['border']}; padding: 6px 6px; font-weight: 600; }}
QPlainTextEdit {{ font-family: monospace; color: {r['red']}; padding: 6px; }}
QGroupBox QTreeWidget {{ border: none; background: transparent; }}
QGroupBox QScrollArea, QGroupBox QScrollArea > QWidget > QWidget
    {{ background: transparent; border: none; }}

QTabWidget::pane {{ border: none; top: -1px; }}
QTabBar::tab {{ background: transparent; color: {r['sub']}; padding: 7px 14px;
    margin-right: 4px; border-radius: 8px; font-weight: 600; }}
QTabBar::tab:hover {{ background: {r['card_hover']}; color: {r['text']}; }}
QTabBar::tab:selected {{ background: {r['selection']}; color: {r['text']}; }}
QTabBar::tab:disabled {{ color: {r['muted']}; }}

QProgressBar {{ background: {r['input']}; border: none; border-radius: 5px; }}
QSplitter::handle {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle {{ background: {r['raised']}; border-radius: 4px; min-height: 24px;
    min-width: 24px; }}
QScrollBar::handle:hover {{ background: {r['muted']}; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page
    {{ background: none; border: none; width: 0; height: 0; }}

QStatusBar {{ background: {r['side']}; color: {r['sub']};
    border-top: 1px solid {r['border']}; }}
QStatusBar::item {{ border: none; }}
QToolTip {{ background: {r['card']}; color: {r['text']}; border: 1px solid {r['border']};
    border-radius: 6px; padding: 6px; }}
QMenu {{ background: {r['card']}; border: 1px solid {r['border']}; border-radius: 8px;
    padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 6px; }}
QMenu::item:selected {{ background: {r['selection']}; }}
QFormLayout QLabel {{ padding: 2px 0; }}
"""


def apply(app, flavour: str = DEFAULT, oled: bool = False) -> Theme:
    """Make `flavour` the look of the whole application, now."""
    global _current
    from PyQt6.QtGui import QColor, QPalette
    from PyQt6.QtWidgets import QStyleFactory

    _current = build(flavour, oled)
    r = _current.roles
    # Fusion draws every widget from the palette and the stylesheet, so the
    # theme looks the same on every desktop instead of half-native.
    fusion = QStyleFactory.create("Fusion")
    if fusion is not None and app.style().name().lower() != "fusion":
        app.setStyle(fusion)
    pal = QPalette()
    for role, key in ((QPalette.ColorRole.Window, "window"),
                      (QPalette.ColorRole.Base, "card"),
                      (QPalette.ColorRole.AlternateBase, "window"),
                      (QPalette.ColorRole.Button, "input"),
                      (QPalette.ColorRole.Text, "text"),
                      (QPalette.ColorRole.WindowText, "text"),
                      (QPalette.ColorRole.ButtonText, "text"),
                      (QPalette.ColorRole.ToolTipBase, "card"),
                      (QPalette.ColorRole.ToolTipText, "text"),
                      (QPalette.ColorRole.Highlight, "selection"),
                      (QPalette.ColorRole.HighlightedText, "text"),
                      (QPalette.ColorRole.PlaceholderText, "muted"),
                      (QPalette.ColorRole.Mid, "border"),
                      (QPalette.ColorRole.Link, "blue")):
        pal.setColor(role, QColor(r[key]))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(r["muted"]))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText,
                 QColor(r["muted"]))
    app.setPalette(pal)
    # Base size on the font, not in the stylesheet: a stylesheet font-size
    # would override every heading's own size.
    font = app.font()
    if font.pointSizeF() < 10:
        font.setPointSizeF(10)
        app.setFont(font)
    app.setStyleSheet(stylesheet(_current))
    return _current
