"""The UI's end of the bridge: connect, read the event stream, send commands.

Small on purpose: the PyQt6 window (`usbsanity ui`), the terminal UI
(`usbsanity ui --follow`), scripts and the tests all want the same few verbs:
iterate events, allow, block, clean.
"""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import protocol as P


class EventClient:
    """A reading/commanding connection to the daemon's UI socket.

    Usable as a context manager. Iterating it yields decoded messages (each a
    dict with a `type` of hello/snapshot/event/error) until the server closes.
    """

    def __init__(self, socket_path: str | Path) -> None:
        self.path = Path(socket_path)
        self._sock: socket.socket | None = None
        self._buf = b""

    def connect(self, timeout: float | None = None) -> "EventClient":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if timeout is not None:
            sock.settimeout(timeout)
        sock.connect(str(self.path))
        self._sock = sock
        return self

    def __enter__(self) -> "EventClient":
        if self._sock is None:
            self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def messages(self) -> Iterator[dict[str, Any]]:
        """Yield one decoded message per line until the connection closes.

        A line that will not parse is skipped rather than fatal: the stream is
        a feed to watch, and one bad frame should not end the watch.
        """
        if self._sock is None:
            raise RuntimeError("not connected")
        while True:
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    yield P.loads(line)
                except ValueError:
                    continue
            try:
                chunk = self._sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            self._buf += chunk

    __iter__ = messages

    # -- commands ----------------------------------------------------------
    def _send(self, message: dict[str, Any]) -> None:
        if self._sock is None:
            raise RuntimeError("not connected")
        self._sock.sendall(P.dumps(message))

    def allow(self, devpath: str) -> None:
        self._send(P.command(P.CMD_ALLOW, devpath))

    def block(self, devpath: str) -> None:
        self._send(P.command(P.CMD_BLOCK, devpath))

    def clean(self, devpath: str) -> None:
        self._send(P.command(P.CMD_CLEAN, devpath))

    def scan(self, devpath: str) -> None:
        self._send(P.command(P.CMD_SCAN, devpath))

    def request_snapshot(self) -> None:
        self._send(P.command(P.CMD_SNAPSHOT))

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
