"""The daemon's end of the UI bridge: a Unix-domain socket that streams events
out and takes allow/block commands in.

Why a socket and not the pending file the CLI reads
---------------------------------------------------
`pending.json` tells you *that* a device is held; it cannot show you the
keystroke payload a caged device typed, because that only ever exists in the
daemon's memory. The UI's whole reason to exist -- "here is what this device
tried to do, allow or block it" -- needs that payload the instant it is
captured. So the daemon streams every report as it happens, and the UI listens.

Security
--------
This socket can *authorize a USB device*. If anyone on the machine could write
to it, anyone could clear a BadUSB. Two things stop that:

1. the socket file is created mode 0660 and owned by the one human the alerts
   are for, so the kernel refuses a connection from anyone else; and
2. every command is checked against the peer's real uid (SO_PEERCRED) before
   it is acted on, so even a connected peer can only command as root or as
   that owner. Reading the stream is harmless; only commands are gated.

Threading
---------
The event bus dispatches on the publisher's thread, and that thread is the
detection pipeline -- it must never block on a slow UI. So the bus handler
only drops a pre-serialized line into each client's bounded queue and returns;
a per-client writer thread does the actual socket writes, and a full queue
drops the laggard rather than stalling the daemon.
"""

import os
import socket
import struct
import threading
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..core.events import Event, EventBus, Topic
from ..core.log import get_logger
from . import protocol as P

log = get_logger("ipc.server")

# What the UI is shown. Detection, both sandboxes, and the final ruling --
# everything a person would want to see or act on. Not the low-level
# device.detected/profiled chatter, which says nothing a verdict does not.
DEFAULT_TOPICS = (
    Topic.DEVICE_DETECTED,
    Topic.DEVICE_PROFILED,
    Topic.DEVICE_ANALYZED,
    Topic.SANDBOX_REPORT,
    Topic.SANDBOX_STORAGE,
    Topic.STORAGE_CLEANED,
    Topic.POLICY_DECISION,
    Topic.DEVICE_REMOVED,
)

_PEERCRED_SIZE = struct.calcsize("3i")


def peer_uid(conn: socket.socket) -> int | None:
    """The uid of the process on the other end, or None if it cannot be read."""
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED_SIZE)
        _pid, uid, _gid = struct.unpack("3i", creds)
        return uid
    except OSError:
        return None


class _ClientConn:
    """One connected UI. Owns a writer thread and a reader thread so a hung
    socket in either direction cannot wedge the other."""

    def __init__(self, server: "EventServer", conn: socket.socket, uid: int | None):
        self.server = server
        self.conn = conn
        self.uid = uid
        self.queue: "deque[bytes]" = deque()
        self._wake = threading.Condition()
        self._closed = threading.Event()
        self.writer = threading.Thread(target=self._write_loop,
                                       name="usbsanity-ipc-w", daemon=True)
        self.reader = threading.Thread(target=self._read_loop,
                                       name="usbsanity-ipc-r", daemon=True)

    def start(self) -> None:
        self.writer.start()
        self.reader.start()

    def send(self, line: bytes) -> None:
        """Queue one line for this client. Drops the whole client if it has
        fallen hopelessly behind -- a UI that cannot keep up with USB events
        is not one worth blocking the daemon for."""
        with self._wake:
            if len(self.queue) >= self.server.queue_limit:
                log.warning("UI client uid=%s too slow; dropping it", self.uid)
                self.close()
                return
            self.queue.append(line)
            self._wake.notify()

    def _write_loop(self) -> None:
        while not self._closed.is_set():
            with self._wake:
                while not self.queue and not self._closed.is_set():
                    self._wake.wait(1.0)
                if self._closed.is_set():
                    break
                line = self.queue.popleft()
            try:
                self.conn.sendall(line)
            except OSError:
                self.close()
                return

    def _read_loop(self) -> None:
        buf = b""
        try:
            while not self._closed.is_set():
                try:
                    chunk = self.conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break               # peer closed
                buf += chunk
                if len(buf) > P.MAX_COMMAND_BYTES:
                    # No command we send is this long; a peer flooding one
                    # unterminated line is not a UI. Cut it off.
                    log.warning("UI client uid=%s sent an overlong line; closing",
                                self.uid)
                    break
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self.server._on_command(self, line)
        finally:
            self.close()

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        with self._wake:
            self._wake.notify_all()
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.conn.close()
        except OSError:
            pass
        self.server._drop(self)


class EventServer:
    """Streams bus events to connected UIs and turns their commands back into
    `USER_COMMAND` events the policy engine already knows how to handle."""

    def __init__(self, bus: EventBus, *, socket_path: str | Path,
                 owner_uid: int | None = None,
                 snapshot: Callable[[], list[dict[str, Any]]] | None = None,
                 devices: Callable[[], list[dict[str, Any]]] | None = None,
                 daemon_info: Callable[[], dict[str, Any]] | None = None,
                 topics: tuple[str, ...] = DEFAULT_TOPICS,
                 recent: int = 64, queue_limit: int = 512) -> None:
        self.bus = bus
        self.path = Path(socket_path)
        # Commands are honoured from root and from the one human the socket
        # belongs to; everyone else can watch but not touch. `None` owner means
        # nobody but root, which is the safe default when we cannot tell who
        # the human is.
        self.owner_uid = owner_uid
        self._command_uids = {0} | ({owner_uid} if owner_uid is not None else set())
        self._snapshot = snapshot or (lambda: [])
        self._devices = devices or (lambda: [])
        self._daemon_info = daemon_info or (lambda: {})
        self.topics = topics
        self.queue_limit = queue_limit
        self._recent: "deque[dict[str, Any]]" = deque(maxlen=recent)
        self._clients: set[_ClientConn] = set()
        self._lock = threading.RLock()
        self._sock: socket.socket | None = None
        self._accept: threading.Thread | None = None
        self._running = threading.Event()

    def set_owner(self, uid: int | None) -> None:
        """Set who, besides root, owns the socket and may command it. Call
        before `start()` -- once bound, the file's ownership is already set."""
        self.owner_uid = uid
        self._command_uids = {0} | ({uid} if uid is not None else set())

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # A socket left by a daemon that crashed is not an error: unlink it
        # and rebind, the same way a pidfile is reclaimed.
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self.path))
        self._restrict(self.path)
        sock.listen(8)
        self._sock = sock
        self._running.set()
        for topic in self.topics:
            self.bus.subscribe(topic, self._on_event)
        self._accept = threading.Thread(target=self._accept_loop,
                                        name="usbsanity-ipc", daemon=True)
        self._accept.start()
        log.info("UI socket listening on %s (commands: uid %s)",
                 self.path, ", ".join(str(u) for u in sorted(self._command_uids)))

    def _restrict(self, path: Path) -> None:
        """Owner + root only. The socket can authorize hardware; it is not a
        thing to leave world-accessible."""
        try:
            if self.owner_uid is not None:
                os.chown(path, self.owner_uid, -1)
                os.chmod(path, 0o660)
            else:
                os.chmod(path, 0o600)
        except OSError as exc:
            # Fall back to the tightest mode and keep going: a socket only root
            # can reach is useless to the UI but never a security regression.
            log.error("could not set ownership on %s (%s); root-only", path, exc)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def stop(self) -> None:
        self._running.clear()
        self.bus.unsubscribe(self._on_event)
        if self._sock is not None:
            try:
                self._sock.close()     # unblocks accept()
            except OSError:
                pass
            self._sock = None
        for client in list(self._clients):
            client.close()
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        log.info("UI socket closed")

    # -- accepting ---------------------------------------------------------
    def _accept_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while self._running.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                break                  # socket closed by stop()
            uid = peer_uid(conn)
            client = _ClientConn(self, conn, uid)
            with self._lock:
                self._clients.add(client)
                greeting = [P.dumps(P.hello()), P.dumps(self._full_snapshot())]
            for line in greeting:
                client.send(line)
            client.start()
            log.info("UI connected (uid=%s), %d client(s)", uid, len(self._clients))

    def _drop(self, client: _ClientConn) -> None:
        with self._lock:
            self._clients.discard(client)

    def _full_snapshot(self) -> dict[str, Any]:
        def safe(fn, default):
            # A broken inventory must not stop a UI from connecting at all.
            try:
                return fn()
            except Exception:
                log.exception("snapshot provider failed")
                return default
        return P.snapshot(safe(self._snapshot, []), list(self._recent),
                          devices=safe(self._devices, []),
                          daemon=safe(self._daemon_info, {}))

    # -- bus -> UI ---------------------------------------------------------
    def _on_event(self, event: Event) -> None:
        """Runs on the publisher's thread (the pipeline). Serialize once, fan
        out, return -- never block here."""
        message = P.event(event.topic, event.payload, ts=event.ts)
        line = P.dumps(message)
        with self._lock:
            self._recent.append(message)
            clients = list(self._clients)
        for client in clients:
            client.send(line)

    # -- UI -> bus ---------------------------------------------------------
    def _on_command(self, client: _ClientConn, line: bytes) -> None:
        cmd = P.parse_command(line)
        if cmd is None:
            client.send(P.dumps(P.error("unrecognised command")))
            return
        if client.uid not in self._command_uids:
            log.warning("refusing %s from uid=%s (not owner or root)",
                        cmd["cmd"], client.uid)
            client.send(P.dumps(P.error("not authorised to send commands")))
            return
        if cmd["cmd"] == P.CMD_SNAPSHOT:
            client.send(P.dumps(self._full_snapshot()))
            return
        log.info("UI (uid=%s) commands %s %s", client.uid, cmd["cmd"], cmd["devpath"])
        if cmd["cmd"] in (P.CMD_CLEAN, P.CMD_SCAN):
            # Not decisions on a held device: the daemon's storage cage owns
            # these, so they get their own topics rather than USER_COMMAND.
            topic = Topic.USER_CLEAN if cmd["cmd"] == P.CMD_CLEAN else Topic.USER_SCAN
            self.bus.publish(topic, {"devpath": cmd["devpath"], "uid": client.uid})
            return
        # The policy engine already owns "decide a held device"; we just hand
        # the command to it on the bus, exactly as its docstring expects.
        self.bus.publish(Topic.USER_COMMAND,
                         {"action": cmd["cmd"], "devpath": cmd["devpath"]})

    @property
    def clients(self) -> int:
        with self._lock:
            return len(self._clients)
