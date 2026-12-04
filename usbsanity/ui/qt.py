"""The on-screen UI (M8): a PyQt6 dashboard that runs on any desktop with Qt.

Standard widgets, following the desktop's own theme (light or dark, Breeze,
Adwaita, Fusion...), in three pages:

- Dashboard: live counts, what needs you now (with Allow / Block / Clean
  virus), and a live activity feed;
- Devices: every device on the bus in a sortable table, and for the selected
  one everything USBSanity knows -- identity, interfaces, risk findings,
  what the keystroke cage or drive scan saw, and its history;
- Activity: the full event log, filterable.

Plus a tray icon in the colour of the worst alert, and a notification when a
device needs you while the window is hidden.

Three parts, kept apart:

- `Connection`: a QThread that owns the daemon socket, emits every message,
  and reconnects with backoff when the daemon restarts;
- `AlertStore` + `DeviceRegistry` (ui.state, ui.registry): decide what is
  shown -- no Qt, fully tested;
- the widgets below, which only render those and turn clicks into commands.

Everything shown about a device -- names, serials, findings, a captured
payload -- is chosen by whoever built it. Labels are forced to plain text,
item views never render markup, and tooltips are HTML-escaped: an attacker
does not get to put HTML in front of the person deciding whether to trust
their device.
"""

from __future__ import annotations

import html
import socket
import sys
import threading
import time

from PyQt6.QtCore import QSize, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QBrush, QColor, QFont, QIcon, QPainter, QPainterPath, QPixmap
from PyQt6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox,
                             QFormLayout, QFrame, QGridLayout, QGroupBox, QHBoxLayout,
                             QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                             QMainWindow, QMenu, QPlainTextEdit, QProgressBar, QPushButton,
                             QScrollArea, QSizePolicy, QSplitter, QStackedWidget, QStyle,
                             QSystemTrayIcon, QTabWidget, QTreeWidget, QTreeWidgetItem,
                             QVBoxLayout, QWidget)

from ..core.models import USB_CLASS_NAMES
from ..ipc import EventClient, protocol as P
from . import themes
from .registry import BAD, OK, WARN, DeviceInfo, DeviceRegistry
from .state import AlertStore

# Colours are named by meaning and resolved against the active Catppuccin
# theme when drawn (ui.themes), so switching theme recolours everything.
STATE_COLOR = {"authorized": "green", "blocked": "red", "held": "purple",
               "inspecting": "amber", "cleaning": "blue", "observed": "amber",
               "removed": "grey"}
VERDICT_COLOR = {"block": "red", "prompt": "purple", "inspect": "amber", "allow": "green"}
LEVEL_COLOR = {BAD: "red", WARN: "amber", OK: "green"}
SEVERITY_COLOR = {"critical": "red", "high": "red", "medium": "amber", "low": "blue",
                  "info": "grey"}
col = themes.color
RANK = {"block": 3, "prompt": 2, "inspect": 1}
BLOCK_COMMAND = "sudo python3 -m usbsanity -c ~/.config/usbsanity/config.toml watch"
EVENT_NAMES = {"device.detected": "Plugged in", "device.profiled": "Descriptors read",
               "device.analyzed": "Risk assessed", "policy.decision": "Decision",
               "sandbox.report": "Keystroke cage", "sandbox.storage": "Drive scan",
               "sandbox.cleaned": "Virus cleaned", "device.removed": "Unplugged"}


# -- small helpers ------------------------------------------------------------------------
def plain(text: str = "", *, size: int | None = None, bold: bool = False,
          color: str | None = None, wrap: bool = True, select: bool = False) -> QLabel:
    """A label that can never render markup, whatever the device called itself."""
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(text)
    label.setWordWrap(wrap)
    if select:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if size or bold:
        font = label.font()
        if size:
            font.setPointSizeF(size)
        font.setBold(bold)
        label.setFont(font)
    if color:
        set_tone(label, color)
    return label


def set_tone(label: QLabel, tone: str) -> None:
    """Colour a label by meaning. Theme tones go through the stylesheet (so a
    theme switch recolours them live); anything else is resolved now."""
    if tone in themes.TONES:
        label.setStyleSheet("")
        label.setProperty("tone", tone)
        label.style().unpolish(label)
        label.style().polish(label)
    else:
        label.setStyleSheet(f"color: {col(tone)};")


def heading(text: str) -> QLabel:
    h = plain(text, wrap=False)
    h.setObjectName("h1")
    return h


def kind(button: QPushButton, k: str) -> QPushButton:
    """primary (green) / danger (red) / warn (amber): coloured by the theme."""
    button.setProperty("kind", k)
    return button


def safe_tooltip(text: str) -> str:
    """Tooltips are rich text whenever Qt guesses they might be; escaping
    makes the guess harmless."""
    return f"<p style='white-space:pre-wrap'>{html.escape(text)}</p>" if text else ""


def dot(color: str, size: int = 12) -> QIcon:
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QColor(col(color)))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawEllipse(1, 1, size - 2, size - 2)
    p.end()
    return QIcon(pix)


def shield_icon(color: str, count: int = 0) -> QIcon:
    """The app and tray icon: a shield in the worst verdict's colour."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    path = QPainterPath()
    path.moveTo(32, 4)
    path.lineTo(56, 13)
    path.cubicTo(56, 38, 46, 52, 32, 60)
    path.cubicTo(18, 52, 8, 38, 8, 13)
    path.closeSubpath()
    p.fillPath(path, QColor(col(color)))
    if count:
        p.setPen(QColor("white"))
        font = QFont()
        font.setPixelSize(28)
        font.setBold(True)
        p.setFont(font)
        p.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, str(min(count, 9)))
    p.end()
    return QIcon(pix)


def glyph(kind: str, color: str, size: int = 22) -> QIcon:
    """Small line icons drawn in the theme's colour, so the sidebar matches
    every flavour instead of mixing in the desktop's icon set."""
    from PyQt6.QtCore import QPointF, QRectF
    from PyQt6.QtGui import QPen
    pix = QPixmap(size * 2, size * 2)                # 2x for crisp edges
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(col(color)), 3.2)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    s = size * 2
    if kind == "dashboard":
        g = s * 0.16
        w = (s - 3 * g) / 2
        for x in (g, 2 * g + w):
            for y in (g, 2 * g + w):
                p.drawRoundedRect(QRectF(x, y, w, w), 4, 4)
    elif kind == "devices":                          # a USB stick
        p.drawRoundedRect(QRectF(s * .30, s * .30, s * .40, s * .58), 5, 5)
        p.drawRect(QRectF(s * .38, s * .10, s * .24, s * .20))
        p.drawLine(QPointF(s * .45, s * .17), QPointF(s * .45, s * .21))
        p.drawLine(QPointF(s * .55, s * .17), QPointF(s * .55, s * .21))
    elif kind == "activity":                         # a pulse line
        pts = [(.08, .55), (.30, .55), (.40, .25), (.55, .80), (.66, .45), (.92, .45)]
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            p.drawLine(QPointF(s * x1, s * y1), QPointF(s * x2, s * y2))
    p.end()
    pix.setDevicePixelRatio(2)
    return QIcon(pix)


def themed(name: str, fallback: QStyle.StandardPixmap) -> QIcon:
    icon = QIcon.fromTheme(name)
    if icon.isNull():
        icon = QApplication.style().standardIcon(fallback)
    return icon


def chip(text: str, color: str) -> QLabel:
    label = plain(text, wrap=False, bold=True)
    label.setStyleSheet(f"color: {col('on_accent')}; background: {col(color)}; "
                        f"border-radius: 6px; padding: 2px 9px; font-size: 9pt;")
    label.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Maximum)
    return label


def clock(ts: float | None) -> str:
    if not ts:
        return "—"
    if time.strftime("%Y%m%d", time.localtime(ts)) == time.strftime("%Y%m%d"):
        return time.strftime("%H:%M:%S", time.localtime(ts))
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def ago(ts: float | None) -> str:
    if not ts:
        return "—"
    s = max(0, time.time() - ts)
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)} min ago"
    if s < 86400:
        return f"{int(s // 3600)} h ago"
    return f"{int(s // 86400)} d ago"


def tree(headers: list[str], *, stretch: int | None = None) -> QTreeWidget:
    t = QTreeWidget()
    t.setHeaderLabels(headers)
    t.setRootIsDecorated(False)
    t.setUniformRowHeights(True)
    t.setAlternatingRowColors(True)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    header = t.header()
    header.setStretchLastSection(stretch is None)
    for i in range(len(headers)):
        header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
    if stretch is not None:
        header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return t


class SortItem(QTreeWidgetItem):
    """Sorts a column by the value stored under UserRole when there is one
    (a score, a timestamp), and by text otherwise."""

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        col = self.treeWidget().sortColumn() if self.treeWidget() else 0
        a = self.data(col, Qt.ItemDataRole.UserRole)
        b = other.data(col, Qt.ItemDataRole.UserRole)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a < b
        return self.text(col).lower() < other.text(col).lower()


def item(values: list[str], *, color: str | None = None, icon: QIcon | None = None,
         tip: str = "") -> QTreeWidgetItem:
    it = SortItem([str(v) for v in values])
    if icon is not None:
        it.setIcon(0, icon)
    if color:
        it.setForeground(0, QBrush(QColor(col(color))))
    if tip:
        for c in range(len(values)):
            it.setToolTip(c, safe_tooltip(tip))
    return it


def text_box(text: str = "", height: int | None = None) -> QPlainTextEdit:
    box = QPlainTextEdit()
    box.setReadOnly(True)
    box.setPlainText(text)
    font = QFont("monospace")
    font.setStyleHint(QFont.StyleHint.Monospace)
    box.setFont(font)
    if height:
        box.setMaximumHeight(height)
    return box


# -- the socket -----------------------------------------------------------------------------
class Connection(QThread):
    """Owns the daemon socket on a background thread.

    Messages reach the GUI thread through a signal; only that thread touches
    widgets or the models. Commands are written from the GUI thread under a
    lock -- a socket can be read on one thread and written on another.
    """

    message = pyqtSignal(dict)
    connected = pyqtSignal(bool, str)

    def __init__(self, socket_path: str) -> None:
        super().__init__()
        self.path = socket_path
        self._client: EventClient | None = None
        self._lock = threading.Lock()
        self._stopping = False

    def run(self) -> None:
        delay = 1.0
        while not self._stopping:
            client = EventClient(self.path)
            try:
                client.connect(timeout=3)
                client._sock.settimeout(None)       # block on reads from here on
            except OSError as exc:
                self.connected.emit(False, f"daemon not reachable ({exc.strerror or exc})"
                                           f" — retrying")
                self._sleep(delay)
                delay = min(delay * 2, 10.0)
                continue
            with self._lock:
                self._client = client
            delay = 1.0
            self.connected.emit(True, self.path)
            for msg in client.messages():
                if self._stopping:
                    break
                self.message.emit(msg)
            with self._lock:
                self._client = None
            client.close()
            if not self._stopping:
                self.connected.emit(False, "daemon disconnected — reconnecting")
                self._sleep(1.0)

    def _sleep(self, seconds: float) -> None:
        for _ in range(int(seconds * 10)):
            if self._stopping:
                return
            self.msleep(100)

    def send(self, cmd: str, devpath: str) -> bool:
        with self._lock:
            if self._client is None:
                return False
            try:
                self._client._send(P.command(cmd, devpath))
                return True
            except (OSError, RuntimeError):
                return False

    def stop(self) -> None:
        self._stopping = True
        with self._lock:
            if self._client is not None and self._client._sock is not None:
                try:
                    self._client._sock.shutdown(socket.SHUT_RDWR)   # unblock recv
                except OSError:
                    pass
        self.wait(3000)


# -- dashboard --------------------------------------------------------------------------------
class StatTile(QFrame):
    def __init__(self, title: str, color: str, hint: str = "") -> None:
        super().__init__()
        self.setObjectName("tile")
        self.setProperty("accent", color)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(2)
        self.value = plain("0", wrap=False)
        self.value.setObjectName("tileValue")
        lay.addWidget(plain(title, color="grey", wrap=False))
        lay.addWidget(self.value)
        self.hint = plain(hint, color="grey", size=8)
        lay.addWidget(self.hint)

    def set(self, value: int, hint: str | None = None) -> None:
        self.value.setText(str(value))
        if hint is not None:
            self.hint.setText(hint)


class AttentionRow(QFrame):
    command = pyqtSignal(str, str)
    open_device = pyqtSignal(str)

    def __init__(self, alert, info: DeviceInfo | None) -> None:
        super().__init__()
        color = VERDICT_COLOR.get(alert.verdict, "grey")
        self.setObjectName("row")
        self.setProperty("accent", color)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 8, 10, 8)
        text = QVBoxLayout()
        text.setSpacing(2)
        top = QHBoxLayout()
        top.addWidget(chip(alert.verdict.upper(), color))
        top.addWidget(plain(alert.label, bold=True, wrap=False), 1)
        top.addWidget(plain(f"{alert.score}/100", color=color, bold=True, wrap=False))
        text.addLayout(top)
        sub = alert.status or alert.reason
        text.addWidget(plain(f"{alert.vidpid} · port {alert.devpath}" +
                             (f" · {info.kind}" if info else ""), color="grey", size=8))
        if sub:
            text.addWidget(plain(sub))
        lay.addLayout(text, 1)

        buttons = QHBoxLayout()
        buttons.setSpacing(6)
        if alert.cleanable:
            b = kind(QPushButton("Clean virus"), "warn")
            b.setToolTip("Move the shortcut virus off this drive into quarantine, then "
                         "rescan it. Your files are not touched.")
            b.clicked.connect(lambda: self.command.emit("clean", alert.devpath))
            buttons.addWidget(b)
        if alert.actionable:
            b = kind(QPushButton("Allow"), "primary")
            b.clicked.connect(lambda: self.command.emit("allow", alert.devpath))
            buttons.addWidget(b)
            b = kind(QPushButton("Block"), "danger")
            b.clicked.connect(lambda: self.command.emit("block", alert.devpath))
            buttons.addWidget(b)
        b = QPushButton("Details")
        b.clicked.connect(lambda: self.open_device.emit(alert.devpath))
        buttons.addWidget(b)
        lay.addLayout(buttons)


class DashboardPage(QWidget):
    command = pyqtSignal(str, str)
    open_device = pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("page")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 12)
        lay.setSpacing(12)

        head = QHBoxLayout()
        head.addWidget(heading("Overview"))
        head.addStretch(1)
        self.mode = plain("", color="grey", wrap=False)
        head.addWidget(self.mode)
        lay.addLayout(head)

        # Shown in observe-only mode: nothing is being blocked, and how to
        # change that. Switching needs the root daemon restarted, so the
        # window offers the exact command rather than pretending to toggle it.
        self.banner = QFrame()
        self.banner.setObjectName("row")
        self.banner.setProperty("accent", "amber")
        bl = QHBoxLayout(self.banner)
        bl.setContentsMargins(14, 10, 12, 10)
        btext = QVBoxLayout()
        btext.setSpacing(2)
        btext.addWidget(plain("Observe-only mode — USBSanity is watching, not blocking",
                              bold=True, color="amber"))
        btext.addWidget(plain("Devices work as soon as they are plugged in; threats are "
                              "reported here but not stopped. To detect and block, restart "
                              "the daemon in blocking mode:", color="sub"))
        self.block_cmd = plain(BLOCK_COMMAND, select=True)
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.block_cmd.setFont(mono)
        btext.addWidget(self.block_cmd)
        bl.addLayout(btext, 1)
        copy = kind(QPushButton("Copy command"), "warn")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(BLOCK_COMMAND))
        bl.addWidget(copy, 0, Qt.AlignmentFlag.AlignVCenter)
        self.banner.hide()
        lay.addWidget(self.banner)

        grid = QGridLayout()
        grid.setSpacing(10)
        self.tiles = {
            "connected": StatTile("Connected devices", "blue"),
            "held": StatTile("Waiting for you", "purple"),
            "blocked": StatTile("Blocked now", "red"),
            "threats": StatTile("Threats stopped", "amber", "this session"),
        }
        for i, tile in enumerate(self.tiles.values()):
            grid.addWidget(tile, 0, i)
        lay.addLayout(grid)

        split = QSplitter(Qt.Orientation.Vertical)
        attention = QGroupBox("Needs your attention")
        al = QVBoxLayout(attention)
        self.attention_scroll = QScrollArea()
        self.attention_scroll.setWidgetResizable(True)
        self.attention_scroll.setFrameShape(QFrame.Shape.NoFrame)
        al.addWidget(self.attention_scroll)
        split.addWidget(attention)

        live = QGroupBox("Live activity")
        ll = QVBoxLayout(live)
        self.feed = tree(["Time", "Device", "What happened"], stretch=2)
        self.feed.itemDoubleClicked.connect(
            lambda it, _c: it.data(0, Qt.ItemDataRole.UserRole)
            and self.open_device.emit(it.data(0, Qt.ItemDataRole.UserRole)))
        ll.addWidget(self.feed)
        split.addWidget(live)
        split.setSizes([380, 240])
        lay.addWidget(split, 1)

    def render(self, alerts: AlertStore, reg: DeviceRegistry, connected: bool) -> None:
        c = reg.counts()
        self.tiles["connected"].set(c["connected"], f"{c['inspected']} inspected this session")
        self.tiles["held"].set(c["held"], "decide below" if c["held"] else "nothing pending")
        self.tiles["blocked"].set(c["blocked"], "kept without a driver")
        self.tiles["threats"].set(c["threats"], f"{c['cleaned']} drive(s) cleaned"
                                  if c["cleaned"] else "this session")
        d = reg.daemon
        self.banner.setVisible(connected and bool(d) and d.get("mode") != "enforce")
        if not connected:
            self.mode.setText("Not connected to the daemon")
            set_tone(self.mode, "red")
        elif d:
            enforcing = d.get("mode") == "enforce"
            since = f" · running since {clock(d['started'])}" if d.get("started") else ""
            self.mode.setText(("Protecting — new devices are checked before they work"
                               if enforcing else "Observe only — devices are not blocked")
                              + since)
            set_tone(self.mode, "green" if enforcing else "amber")

        holder = QWidget()
        col = QVBoxLayout(holder)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(8)
        if not len(alerts):
            ok = plain("✓  All clear — no USB device needs your attention.",
                       color="green", size=11)
            ok.setAlignment(Qt.AlignmentFlag.AlignCenter)
            col.addStretch(1)
            col.addWidget(ok)
            col.addStretch(1)
        for alert in alerts.alerts.values():
            row = AttentionRow(alert, reg.get(alert.devpath))
            row.command.connect(self.command)
            row.open_device.connect(self.open_device)
            col.addWidget(row)
        col.addStretch(1)
        self.attention_scroll.setWidget(holder)

        self.feed.clear()
        for act in list(reversed(reg.activity))[:200]:
            it = item([clock(act.ts), act.device, act.text],
                      icon=dot(LEVEL_COLOR.get(act.level, "grey")), tip=act.text)
            it.setData(0, Qt.ItemDataRole.UserRole, act.devpath)
            self.feed.addTopLevelItem(it)


# -- devices --------------------------------------------------------------------------------
class DeviceDetail(QWidget):
    command = pyqtSignal(str, str)

    def __init__(self) -> None:
        super().__init__()
        self.devpath = ""
        lay = QVBoxLayout(self)
        lay.setContentsMargins(4, 0, 0, 0)

        head = QHBoxLayout()
        names = QVBoxLayout()
        self.title = plain("Select a device", size=14, bold=True, select=True)
        self.subtitle = plain("", color="grey", select=True)
        names.addWidget(self.title)
        names.addWidget(self.subtitle)
        head.addLayout(names, 1)
        self.state_chip = chip("", "grey")
        self.state_chip.hide()
        head.addWidget(self.state_chip, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(head)

        actions = QHBoxLayout()
        self.allow = kind(QPushButton("Allow"), "primary")
        self.block = kind(QPushButton("Block"), "danger")
        self.clean = kind(QPushButton("Clean virus"), "warn")
        self.scan = QPushButton("Scan drive")
        self.scan.setToolTip("Read this drive's files now, read-only, and look for a "
                             "shortcut virus and other traps")
        self.copy = QPushButton("Copy details")
        for b, cmd in ((self.allow, "allow"), (self.block, "block"), (self.clean, "clean"),
                       (self.scan, "scan")):
            b.clicked.connect(lambda _=False, c=cmd: self.devpath and
                              self.command.emit(c, self.devpath))
            actions.addWidget(b)
        actions.addStretch(1)
        actions.addWidget(self.copy)
        self.copy.clicked.connect(self._copy)
        self.action_note = plain("", color="grey", size=8)
        lay.addLayout(actions)
        lay.addWidget(self.action_note)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        lay.addWidget(self.tabs, 1)

        # Overview
        # Overview and Sandbox are rebuilt per device as a fresh container
        # handed to their scroll area: widgets added one by one to a layout
        # that is already on screen can stay hidden.
        self.overview_scroll = QScrollArea()
        self.overview_scroll.setWidgetResizable(True)
        self.overview_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.overview = QFormLayout()
        self.tabs.addTab(self.overview_scroll, "Overview")

        # Interfaces
        self.interfaces = tree(["#", "Class", "Subclass", "Protocol", "Endpoints", "Notes"],
                               stretch=5)
        self.tabs.addTab(self.interfaces, "Interfaces")

        # Security
        sec = QWidget()
        sl = QVBoxLayout(sec)
        row = QHBoxLayout()
        self.score_label = plain("Risk —", bold=True, wrap=False)
        self.score_bar = QProgressBar()
        self.score_bar.setRange(0, 100)
        self.score_bar.setTextVisible(False)
        self.score_bar.setMaximumHeight(10)
        row.addWidget(self.score_label)
        row.addWidget(self.score_bar, 1)
        sl.addLayout(row)
        self.verdict_reason = plain("", select=True)
        sl.addWidget(self.verdict_reason)
        self.findings = tree(["Severity", "Points", "Finding", "Stage", "ATT&CK"], stretch=2)
        self.findings.currentItemChanged.connect(self._finding_selected)
        sl.addWidget(self.findings, 2)
        self.finding_detail = text_box(height=110)
        self.finding_detail.setPlaceholderText("Select a finding to see why it was raised.")
        sl.addWidget(self.finding_detail)
        self.tabs.addTab(sec, "Security")

        # Sandbox
        self.sandbox_scroll = QScrollArea()
        self.sandbox_scroll.setWidgetResizable(True)
        self.sandbox_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.sandbox_layout = QVBoxLayout()
        self.tabs.addTab(self.sandbox_scroll, "Sandbox")

        # History
        self.history = tree(["Time", "What happened"], stretch=1)
        self.tabs.addTab(self.history, "History")

        self._details_text = ""
        self.show_device(None, None)

    def _copy(self) -> None:
        if self._details_text:
            QApplication.clipboard().setText(self._details_text)

    def _finding_selected(self, cur, _prev) -> None:
        self.finding_detail.setPlainText(cur.data(0, Qt.ItemDataRole.UserRole) or ""
                                         if cur else "")

    def _clear_layout(self, lay) -> None:
        """Empty a layout *now*. deleteLater alone leaves the old widgets on
        screen until the event loop gets round to it, painted under the new."""
        if isinstance(lay, QFormLayout):
            while lay.rowCount():
                lay.removeRow(0)             # deletes the row's widgets at once
            return
        while lay.count():
            child = lay.takeAt(0)
            w = child.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
            elif child.layout() is not None:
                self._clear_layout(child.layout())

    def show_device(self, info: DeviceInfo | None, alert) -> None:
        self.devpath = info.devpath if info else ""
        self.state_chip.hide()
        for b in (self.allow, self.block, self.clean, self.scan, self.copy):
            b.setEnabled(False)
        if info is None:
            self.title.setText("Select a device")
            self.subtitle.setText("Pick a device on the left to see everything "
                                  "USBSanity knows about it.")
            self.action_note.setText("")
            self.tabs.setEnabled(False)
            return
        self.tabs.setEnabled(True)
        d = info.device
        self.title.setText(info.label)
        self.subtitle.setText(f"{info.vid_pid} · port {info.devpath} · {info.kind}")
        self.state_chip.setText(info.state_label)
        self.state_chip.setStyleSheet(chip(info.state_label, STATE_COLOR.get(
            info.state, "grey")).styleSheet())
        self.state_chip.show()

        held = alert is not None and alert.actionable and info.connected
        self.allow.setEnabled(held)
        self.block.setEnabled(held)
        self.clean.setEnabled(info.cleanable and info.connected)
        self.scan.setEnabled(info.is_drive and info.connected and info.state != "inspecting")
        self.scan.setText("Scan again" if info.storage else "Scan drive")
        self.copy.setEnabled(True)
        self.action_note.setText(
            "Waiting for your decision." if held else
            "Scanning the drive…" if info.state == "inspecting" and info.is_drive else
            "A USB shortcut virus was found: Clean virus removes it and keeps your files."
            if self.clean.isEnabled() else
            "This drive's files have not been read yet. Scan drive reads them now, or they "
            "are read automatically when you open the drive." if info.is_drive
            and not info.storage and info.connected else
            "Allow and Block apply to devices held for a decision. To change a device's "
            "standing, use `sudo usbsanity allow/block --remember`.")

        # Overview
        ov = QWidget()
        ov.setObjectName("page")
        self.overview = QFormLayout(ov)
        self.overview.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        self.overview.setHorizontalSpacing(14)
        rows = [
            ("Name", info.label), ("Vendor", d.get("vendor_name") or "—"),
            ("Product", d.get("product_name") or "—"), ("Vendor:Product ID", info.vid_pid),
            ("Serial number", d.get("serial") or "none (cannot be told apart from others)"),
            ("Port", f"{info.devpath}  (bus {d.get('busnum', '?')}, device "
                     f"{d.get('devnum', '?')})"),
            ("Declares", info.kind),
            ("Device class", f"0x{d.get('device_class', 0):02x} / 0x"
                             f"{d.get('device_subclass', 0):02x} / 0x"
                             f"{d.get('device_protocol', 0):02x}"),
            ("USB version", d.get("usb_version") or "—"),
            ("Speed", f"{d.get('speed')} Mbps" if d.get("speed") else "—"),
            ("Power draw", f"{d.get('max_power_ma', 0)} mA"),
            ("Firmware", d.get("bcd_device") or "—"),
            ("Configurations", str(d.get("num_configurations", 1))),
            ("Status", info.state_label + ("" if info.connected else " (no longer connected)")),
            ("Kernel authorized", "yes" if d.get("authorized") else "no"),
            ("Connected before USBSanity started", "yes" if d.get("preexisting") else "no"),
            ("First seen", f"{clock(info.first_seen)} ({ago(info.first_seen)})"),
            ("Last activity", f"{clock(info.last_seen)} ({ago(info.last_seen)})"),
            ("Fingerprint", d.get("fingerprint") or "—"),
        ]
        if d.get("profile_error"):
            rows.append(("Descriptor read error", d["profile_error"]))
        for k, v in rows:
            self.overview.addRow(plain(k, color="muted", wrap=False), plain(str(v), select=True))
        self.overview_scroll.setWidget(ov)
        self._details_text = "\n".join(f"{k}: {v}" for k, v in rows)

        # Interfaces
        self.interfaces.clear()
        for i in d.get("interfaces") or []:
            notes = []
            if i.get("hid_report_length"):
                notes.append(f"HID report descriptor {i['hid_report_length']} bytes")
            if i.get("alt_setting"):
                notes.append(f"alternate setting {i['alt_setting']}")
            self.interfaces.addTopLevelItem(item([
                i.get("number", "?"),
                i.get("class_name") or USB_CLASS_NAMES.get(i.get("cls", -1),
                                                           f"0x{i.get('cls', 0):02x}"),
                f"0x{i.get('subclass', 0):02x}", f"0x{i.get('protocol', 0):02x}",
                i.get("num_endpoints", len(i.get("endpoints") or [])), "; ".join(notes)]))
        if not d.get("interfaces"):
            self.interfaces.addTopLevelItem(item(["—", "No interface descriptors read", "",
                                                  "", "", ""]))

        # Security
        score = info.score if info.score is not None else 0
        final = (info.decision or {}).get("verdict") or info.verdict
        color = VERDICT_COLOR.get(final, "green" if score < 15 else "amber")
        self.score_label.setText(f"Risk {info.score if info.score is not None else '—'}/100")
        self.score_bar.setValue(score)
        self.score_bar.setStyleSheet(f"QProgressBar::chunk {{ background: {col(color)}; "
                                     f"border-radius: 5px; }}")
        decision = info.decision or {}
        why = decision.get("reason") or info.reason or "No assessment yet."
        self.verdict_reason.setText(
            (f"{str(decision.get('verdict') or info.verdict).upper()} — " if
             (decision.get("verdict") or info.verdict) else "") + why)
        self.findings.clear()
        for f in sorted(info.all_findings, key=lambda f: -(f.get("weight") or 0)):
            sev = str(f.get("severity", "")).lower()
            it = item([sev.capitalize(), f"+{f.get('weight', 0)}", f.get("title", f.get("id")),
                       f.get("stage", ""), ", ".join(f.get("attack") or [])],
                      color=SEVERITY_COLOR.get(sev), icon=dot(SEVERITY_COLOR.get(sev, "grey")))
            it.setData(0, Qt.ItemDataRole.UserRole,
                       f"{f.get('title', '')}\n\n{f.get('detail', '')}\n\nid: {f.get('id', '')}")
            self.findings.addTopLevelItem(it)
        self.finding_detail.clear()
        self.tabs.setTabText(2, f"Security ({len(info.all_findings)})")

        # Sandbox
        sb = QWidget()
        sb.setObjectName("page")
        self.sandbox_layout = QVBoxLayout(sb)
        if not info.sandbox and not info.storage:
            self.sandbox_layout.addWidget(plain(
                "This device was not sandboxed. Keyboards are watched in the keystroke "
                "cage and drives are scanned read-only; this one was decided on its "
                "descriptors alone.", color="grey"))
        if info.sandbox:
            s = info.sandbox
            box = QGroupBox("Keystroke cage")
            form = QFormLayout(box)
            form.addRow("Verdict:", plain(f"{str(s.get('verdict', '')).upper()} — "
                                          f"{s.get('reason', '')}", select=True))
            form.addRow("Keystrokes:", plain(f"{len(s.get('keystrokes') or [])} in "
                                             f"{s.get('duration', 0)} s"))
            form.addRow("Typing speed:", plain(f"{s.get('wpm', 0)} wpm, timing variation "
                                               f"{s.get('interval_cv', 0)}"))
            form.addRow("Contained:", plain("yes — nothing reached the desktop"
                                            if s.get("contained", True) else "NO"))
            if s.get("target"):
                tgt = s["target"]
                form.addRow("Aimed at:", plain(tgt.get("name", "") if isinstance(tgt, dict)
                                               else str(tgt)))
            self.sandbox_layout.addWidget(box)
            if s.get("transcript"):
                self.sandbox_layout.addWidget(plain("What it typed (never executed):",
                                                    bold=True))
                self.sandbox_layout.addWidget(text_box(s["transcript"], 120))
            layers = [l.get("decoded", "") for l in s.get("layers") or [] if isinstance(l, dict)]
            if layers:
                self.sandbox_layout.addWidget(plain("Decoded (hidden inside the payload):",
                                                    bold=True))
                self.sandbox_layout.addWidget(text_box("\n\n".join(layers), 110))
            if s.get("shortcuts"):
                t = tree(["Shortcut", "What it does on this computer"], stretch=1)
                for sc in s["shortcuts"]:
                    t.addTopLevelItem(item([sc.get("chord", ""), sc.get("action", "")]))
                t.setMaximumHeight(130)
                self.sandbox_layout.addWidget(t)
            self._iocs(s.get("iocs"))
        if info.storage:
            st = info.storage
            box = QGroupBox("Drive scan")
            form = QFormLayout(box)
            form.addRow("Verdict:", plain(f"{str(st.get('verdict', '')).upper()} — "
                                          f"{st.get('reason', '')}", select=True))
            form.addRow("Files scanned:", plain(str(st.get("files_scanned", 0))))
            form.addRow("Partitions:", plain(", ".join(st.get("partitions") or []) or "—"))
            if st.get("via") == "desktop":
                form.addRow("Read from:", plain("where your desktop mounted it — "
                                                + ", ".join(st.get("mountpoints") or []),
                                                select=True))
            else:
                form.addRow("Read-only mount:", plain("yes, in an isolated sandbox"
                                                      if st.get("mounted") else "no"))
            if st.get("cleanable"):
                form.addRow("Shortcut virus:", plain(
                    "found — use Clean virus to remove it", color="red"))
            if st.get("error"):
                form.addRow("Error:", plain(st["error"], color="red"))
            self.sandbox_layout.addWidget(box)
            notable = st.get("notable") or []
            if notable:
                t = tree(["File", "Really is", "Why"], stretch=2)
                for n in notable:
                    t.addTopLevelItem(item([n.get("path", ""), n.get("magic", ""),
                                            n.get("note", "")], tip=n.get("note", "")))
                t.setMaximumHeight(170)
                self.sandbox_layout.addWidget(plain("Files worth a look:", bold=True))
                self.sandbox_layout.addWidget(t)
            self._iocs(st.get("iocs"))
        if info.cleaned:
            c = info.cleaned
            self.sandbox_layout.addWidget(plain(
                f"Cleaned: {c.get('moved', 0)} file(s) moved to quarantine"
                f"{' at ' + c['quarantine'] if c.get('quarantine') else ''}."
                if c.get("ok") else f"Cleaning failed: {c.get('error', '')}",
                color="green" if c.get("ok") else "red", select=True))
        self.sandbox_layout.addStretch(1)
        self.sandbox_scroll.setWidget(sb)

        # History
        self.history.clear()
        for act in reversed(info.history):
            self.history.addTopLevelItem(item([clock(act.ts), act.text],
                                              icon=dot(LEVEL_COLOR.get(act.level, "grey")),
                                              tip=act.text))

    def _iocs(self, iocs) -> None:
        if not iocs:
            return
        t = tree(["Indicator", "Value"], stretch=1)
        for i in iocs:
            if isinstance(i, dict):
                t.addTopLevelItem(item([i.get("kind", ""), i.get("value", "")],
                                       color="red" if i.get("sensitive") else None))
            else:
                t.addTopLevelItem(item(["", str(i)]))
        t.setMaximumHeight(150)
        self.sandbox_layout.addWidget(plain("Indicators of compromise:", bold=True))
        self.sandbox_layout.addWidget(t)


class DevicesPage(QWidget):
    command = pyqtSignal(str, str)
    COLUMNS = ["Status", "Device", "Type", "Port", "Risk"]

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("page")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 12)
        head = QHBoxLayout()
        head.addWidget(heading("Devices"))
        head.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by name, ID, port…")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(260)
        head.addWidget(self.search)
        self.unplugged = QCheckBox("Show unplugged")
        self.unplugged.setChecked(True)
        head.addWidget(self.unplugged)
        lay.addLayout(head)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.table = tree(self.COLUMNS, stretch=1)
        header = self.table.header()
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.resizeSection(2, 120)           # Type: elided, so Device keeps room
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.resizeSection(0, 118)
        header.setMinimumSectionSize(40)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(4, Qt.SortOrder.DescendingOrder)   # riskiest first
        split.addWidget(self.table)
        self.detail = DeviceDetail()
        self.detail.command.connect(self.command)
        split.addWidget(self.detail)
        split.setSizes([560, 600])
        lay.addWidget(split, 1)

        self.search.textChanged.connect(lambda _: self._rerender())
        self.unplugged.toggled.connect(lambda _: self._rerender())
        self.table.currentItemChanged.connect(self._selected)
        self._reg: DeviceRegistry | None = None
        self._alerts: AlertStore | None = None

    def _rerender(self) -> None:
        if self._reg is not None:
            self.render(self._alerts, self._reg)

    def select(self, devpath: str) -> None:
        for i in range(self.table.topLevelItemCount()):
            it = self.table.topLevelItem(i)
            if it.data(0, Qt.ItemDataRole.UserRole) == devpath:
                self.table.setCurrentItem(it)
                return

    def _selected(self, cur, _prev) -> None:
        if cur is None or self._reg is None:
            return
        devpath = cur.data(0, Qt.ItemDataRole.UserRole)
        self.detail.show_device(self._reg.get(devpath), self._alerts.get(devpath))

    def render(self, alerts: AlertStore, reg: DeviceRegistry) -> None:
        self._reg, self._alerts = reg, alerts
        keep = self.detail.devpath
        needle = self.search.text().strip().lower()
        self.table.blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.clear()
        for info in reg.devices.values():
            if not info.connected and not self.unplugged.isChecked():
                continue
            hay = " ".join([info.label, info.vid_pid, info.devpath, info.kind,
                            info.device.get("serial") or ""]).lower()
            if needle and needle not in hay:
                continue
            risk = "—" if info.score is None else str(info.score)
            it = item([info.state_label, info.label, info.kind, info.devpath, risk],
                      icon=dot(STATE_COLOR.get(info.state, "grey")),
                      tip=f"{info.label}\n{info.vid_pid} · port {info.devpath}\n"
                          f"{info.state_label}")
            it.setData(0, Qt.ItemDataRole.UserRole, info.devpath)
            it.setData(4, Qt.ItemDataRole.UserRole, info.score if info.score is not None
                       else -1)                # sort by value, not text
            it.setTextAlignment(4, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if info.score is not None and info.score >= 70:
                it.setForeground(4, QBrush(QColor(col("red"))))
            if not info.connected:
                for c in range(len(self.COLUMNS)):
                    it.setForeground(c, QBrush(QColor(col("grey"))))
            self.table.addTopLevelItem(it)
        self.table.setSortingEnabled(True)
        self.table.blockSignals(False)
        if keep and reg.get(keep):
            self.select(keep)
            self.detail.show_device(reg.get(keep), alerts.get(keep))
        elif self.table.topLevelItemCount():
            self.table.setCurrentItem(self.table.topLevelItem(0))
        else:
            self.detail.show_device(None, None)


# -- activity -----------------------------------------------------------------------------------
class ActivityPage(QWidget):
    open_device = pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("page")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 12)
        head = QHBoxLayout()
        head.addWidget(heading("Activity"))
        head.addStretch(1)
        self.level = QComboBox()
        self.level.addItems(["Everything", "Warnings and problems", "Problems only"])
        head.addWidget(self.level)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter…")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(240)
        head.addWidget(self.search)
        lay.addLayout(head)
        self.log = tree(["Time", "Device", "Port", "Event", "Details"], stretch=4)
        self.log.itemDoubleClicked.connect(
            lambda it, _c: it.data(0, Qt.ItemDataRole.UserRole)
            and self.open_device.emit(it.data(0, Qt.ItemDataRole.UserRole)))
        lay.addWidget(self.log, 1)
        self.count = plain("", color="grey")
        lay.addWidget(self.count)
        self.level.currentIndexChanged.connect(lambda _: self._rerender())
        self.search.textChanged.connect(lambda _: self._rerender())
        self._reg: DeviceRegistry | None = None

    def _rerender(self) -> None:
        if self._reg is not None:
            self.render(self._reg)

    def render(self, reg: DeviceRegistry) -> None:
        self._reg = reg
        allowed = [{OK, WARN, BAD, "info"}, {WARN, BAD}, {BAD}][self.level.currentIndex()]
        needle = self.search.text().strip().lower()
        self.log.clear()
        shown = 0
        for act in reversed(reg.activity):
            if act.level not in allowed:
                continue
            if needle and needle not in f"{act.device} {act.devpath} {act.text} {act.kind}".lower():
                continue
            it = item([clock(act.ts), act.device, act.devpath,
                       EVENT_NAMES.get(act.kind, act.kind), act.text],
                      icon=dot(LEVEL_COLOR.get(act.level, "grey")), tip=act.text)
            it.setData(0, Qt.ItemDataRole.UserRole, act.devpath)
            self.log.addTopLevelItem(it)
            shown += 1
        self.count.setText(f"{shown} of {len(reg.activity)} event(s)")


# -- the window ---------------------------------------------------------------------------------
class MainWindow(QMainWindow):
    PAGES = ("Dashboard", "Devices", "Activity")

    def __init__(self, store: AlertStore, sender, *, registry: DeviceRegistry | None = None,
                 tray: bool = True) -> None:
        super().__init__()
        self.store = store
        self.registry = registry or DeviceRegistry()
        self.sender = sender                    # (cmd, devpath) -> bool
        self.is_connected = False
        self.setWindowTitle("USBSanity")
        self.setWindowIcon(shield_icon("green"))
        self.resize(1180, 760)
        self.setMinimumSize(QSize(860, 540))

        central = QWidget()
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        side = QWidget()
        side.setObjectName("side")
        side.setFixedWidth(210)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(0)
        brand = QHBoxLayout()
        brand.setContentsMargins(16, 16, 12, 12)
        logo = QLabel()
        logo.setPixmap(shield_icon("green").pixmap(30, 30))
        self.logo = logo
        brand.addWidget(logo)
        names = QVBoxLayout()
        names.setSpacing(0)
        brand_name = plain("USBSanity", wrap=False)
        brand_name.setObjectName("brand")
        names.addWidget(brand_name)
        names.addWidget(plain("USB device guard", color="grey", size=8, wrap=False))
        brand.addLayout(names, 1)
        sl.addLayout(brand)

        self.nav = QListWidget()
        self.nav.setIconSize(QSize(22, 22))
        self.nav.setFrameShape(QFrame.Shape.NoFrame)
        self.nav.setObjectName("nav")
        icons = [glyph("dashboard", "sub"), glyph("devices", "sub"),
                 glyph("activity", "sub")]
        for name, icon in zip(self.PAGES, icons):
            self.nav.addItem(QListWidgetItem(icon, name))
        sl.addWidget(self.nav, 1)
        # Appearance: Catppuccin flavour and the OLED (true black) switch.
        look = QVBoxLayout()
        look.setContentsMargins(14, 8, 14, 6)
        look.setSpacing(6)
        look.addWidget(plain("Theme", color="muted", size=8, wrap=False))
        self.theme_box = QComboBox()
        for key, name in themes.FLAVOUR_NAMES.items():
            self.theme_box.addItem(f"Catppuccin {name}", key)
        self.theme_box.setToolTip("Catppuccin flavour: Mocha, Macchiato and Frappé are "
                                  "dark, Latte is light")
        look.addWidget(self.theme_box)
        self.oled_box = QCheckBox("OLED black")
        self.oled_box.setToolTip("Pure black backgrounds, for OLED screens "
                                 "(dark flavours only)")
        look.addWidget(self.oled_box)
        sl.addLayout(look)
        self.theme_box.currentIndexChanged.connect(lambda _: self._theme_changed())
        self.oled_box.toggled.connect(lambda _: self._theme_changed())
        self.settings = None                    # QSettings, set by run()

        self.version = plain("", color="muted", size=8)
        self.version.setContentsMargins(16, 0, 8, 10)
        sl.addWidget(self.version)
        outer.addWidget(side)

        self.stack = QStackedWidget()
        self.dashboard = DashboardPage()
        self.devices = DevicesPage()
        self.activity = ActivityPage()
        for page in (self.dashboard, self.devices, self.activity):
            self.stack.addWidget(page)
        outer.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)

        for page in (self.dashboard, self.devices):
            page.command.connect(self.command)
        self.dashboard.open_device.connect(self.open_device)
        self.activity.open_device.connect(self.open_device)

        self.conn_label = plain("Connecting…", wrap=False)
        self.statusBar().addPermanentWidget(self.conn_label)

        self.tray: QSystemTrayIcon | None = None
        if tray and QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(shield_icon("green"), self)
            menu = QMenu()
            show = QAction("Open USBSanity", menu)
            show.triggered.connect(self.bring_up)
            quit_ = QAction("Quit", menu)
            quit_.triggered.connect(QApplication.instance().quit)
            menu.addAction(show)
            menu.addSeparator()
            menu.addAction(quit_)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(self._tray_clicked)
            self.tray.show()

        # Bursts of events (a snapshot replaying its backlog) render once.
        self._render_timer = QTimer(self)
        self._render_timer.setSingleShot(True)
        self._render_timer.setInterval(60)
        self._render_timer.timeout.connect(self.render)
        # Relative times ("3 min ago") and the daemon line stay current.
        self._tick = QTimer(self)
        self._tick.setInterval(30_000)
        self._tick.timeout.connect(self.render)
        self._tick.start()
        self._known_alerts: set[str] = set()
        self.render()

    # -- appearance --------------------------------------------------------------------
    def set_theme(self, flavour: str, oled: bool) -> None:
        """Apply a theme and reflect it in the sidebar controls."""
        theme = themes.apply(QApplication.instance(), flavour, oled)
        for w, value in ((self.theme_box, self.theme_box.findData(theme.flavour)),):
            w.blockSignals(True)
            w.setCurrentIndex(max(0, value))
            w.blockSignals(False)
        self.oled_box.blockSignals(True)
        self.oled_box.setChecked(theme.oled)
        self.oled_box.setEnabled(theme.dark)
        self.oled_box.blockSignals(False)
        if self.settings is not None:
            self.settings.setValue("theme", theme.flavour)
            self.settings.setValue("oled", theme.oled)
        for row, kind_ in enumerate(("dashboard", "devices", "activity")):
            self.nav.item(row).setIcon(glyph(kind_, "sub"))
        self.render()                            # icons, chips and bars redraw

    def _theme_changed(self) -> None:
        self.set_theme(self.theme_box.currentData(), self.oled_box.isChecked())

    # -- rendering ---------------------------------------------------------------------
    def schedule(self) -> None:
        self._render_timer.start()

    def render(self) -> None:
        self.dashboard.render(self.store, self.registry, self.is_connected)
        self.devices.render(self.store, self.registry)
        self.activity.render(self.registry)

        n = len(self.store)
        nav = self.nav.item(0)
        nav.setText("Dashboard" + (f"  ({n})" if n else ""))
        worst = max((a.verdict for a in self.store.alerts.values()),
                    key=lambda v: RANK.get(v, 0), default="")
        color = VERDICT_COLOR.get(worst, "green") if worst else "green"
        icon = shield_icon(color, n)
        self.setWindowIcon(icon)
        self.logo.setPixmap(shield_icon(color).pixmap(30, 30))
        d = self.registry.daemon
        self.version.setText(f"daemon {d.get('version', '?')} · "
                             f"{'enforcing' if d.get('mode') == 'enforce' else 'observe only'}"
                             if d else "")
        self.setWindowTitle(f"USBSanity — {n} need attention" if n else "USBSanity")
        if self.tray is not None:
            self.tray.setIcon(icon)
            self.tray.setToolTip(f"USBSanity — {n} device(s) need attention" if n
                                 else "USBSanity — all clear")

        new = set(self.store.alerts) - self._known_alerts
        if new:
            alert = self.store.get(sorted(new)[-1])
            if self.tray is not None and not self.isActiveWindow():
                self.tray.showMessage(
                    "USBSanity", f"{alert.label}: {alert.reason or alert.verdict}",
                    QSystemTrayIcon.MessageIcon.Warning, 8000)
        self._known_alerts = set(self.store.alerts)

    def open_device(self, devpath: str) -> None:
        self.nav.setCurrentRow(1)
        self.devices.select(devpath)

    def bring_up(self) -> None:
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def _tray_clicked(self, reason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.hide() if self.isVisible() else self.bring_up()

    def closeEvent(self, event) -> None:
        # With a tray, closing hides: alerts must still be able to reach you.
        if self.tray is not None and self.tray.isVisible():
            self.hide()
            event.ignore()
        else:
            event.accept()

    # -- input ------------------------------------------------------------------------
    def command(self, cmd: str, devpath: str) -> None:
        if not self.sender(cmd, devpath):
            self.statusBar().showMessage("Not connected to the daemon — nothing was sent.",
                                         8000)
            return
        if cmd == "clean":
            self.store.cleaning(devpath)
            self.registry.cleaning(devpath)
            self.statusBar().showMessage("Cleaning the drive…", 5000)
        elif cmd == "scan":
            self.registry.scanning(devpath)
            self.statusBar().showMessage("Scanning the drive…", 5000)
        else:
            self.store.decided(devpath)
            self.statusBar().showMessage(f"Sent: {cmd} {devpath}", 5000)
        self.render()

    def on_message(self, msg: dict) -> None:
        if msg.get("type") == "error":
            self.statusBar().showMessage(f"The daemon refused: {msg.get('reason', '?')}",
                                         10000)
            return
        changed = self.store.handle(msg)
        changed = self.registry.handle(msg) or changed
        if changed:
            self.schedule()

    def on_connected(self, ok: bool, detail: str) -> None:
        self.is_connected = ok
        self.conn_label.setText(("● Connected" if ok else "● Disconnected"))
        set_tone(self.conn_label, "green" if ok else "red")
        self.conn_label.setToolTip(safe_tooltip(detail))
        if ok:
            # The daemon sends a full snapshot on connect: start from it.
            self.store.clear()
            self.registry.clear()
            self.statusBar().showMessage(f"Connected to {detail}", 5000)
        else:
            self.statusBar().showMessage(detail)
        self.schedule()


def _start_theme(window: "MainWindow", flavour: str | None, oled: bool | None) -> None:
    """Theme from the command line if given, else the last one used."""
    from PyQt6.QtCore import QSettings
    settings = QSettings("usbsanity", "ui")
    saved_flavour = str(settings.value("theme", themes.DEFAULT))
    saved_oled = str(settings.value("oled", "false")).lower() in ("true", "1")
    window.settings = settings
    window.set_theme(flavour or saved_flavour, saved_oled if oled is None else oled)


def run(socket_path: str, *, demo: bool = False, theme: str | None = None,
        oled: bool | None = None) -> int:
    """Start the window. Returns the Qt exit code."""
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("USBSanity")
    app.setApplicationDisplayName("USBSanity")
    app.setDesktopFileName("usbsanity")
    app.setQuitOnLastWindowClosed(not QSystemTrayIcon.isSystemTrayAvailable())
    store = AlertStore()

    if demo:
        from .demo import demo_clean_result, demo_messages
        window: MainWindow

        def demo_send(cmd: str, devpath: str) -> bool:
            if cmd == "clean":
                info = window.registry.get(devpath)
                steps = demo_clean_result(devpath, info.label if info else "USB drive")
                for delay, step in zip((1200, 2600, 2700), steps):
                    QTimer.singleShot(delay, lambda s=step: window.on_message(s))
            return True

        window = MainWindow(store, demo_send)
        _start_theme(window, theme, oled)
        window.on_connected(True, "demo — no daemon, nothing here is real")
        for msg in demo_messages():
            window.on_message(msg)
        window.render()
        window.bring_up()
        return app.exec()

    conn = Connection(socket_path)
    window = MainWindow(store, conn.send)
    _start_theme(window, theme, oled)
    conn.message.connect(window.on_message)
    conn.connected.connect(window.on_connected)
    window.statusBar().showMessage(f"Connecting to {socket_path} …")
    window.bring_up()
    conn.start()
    app.aboutToQuit.connect(conn.stop)
    return app.exec()
