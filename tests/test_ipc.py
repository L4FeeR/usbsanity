"""Tests for M8's daemon<->UI bridge.

The socket can authorize hardware, so the tests pin down the two things that
matter: the stream carries what the UI needs to show, and a command is acted
on only when it comes from someone allowed to give it. The Quickshell
front-end is QML and is not exercised here; everything it relies on is.
"""

import os
import socket
import stat
import time

import pytest

from usbsanity.analyzer import analyze
from usbsanity.analyzer import samples as S
from usbsanity.core.events import EventBus, Topic
from usbsanity.ipc import EventClient, EventServer, protocol as P


# -- protocol ---------------------------------------------------------------
class TestProtocol:
    def test_dumps_is_one_line(self):
        line = P.dumps(P.hello())
        assert line.endswith(b"\n") and line.count(b"\n") == 1
        assert P.loads(line) == P.hello()

    def test_loads_rejects_non_objects(self):
        with pytest.raises(ValueError):
            P.loads("[1, 2, 3]")

    def test_event_serializes_an_assessment(self):
        assessment = analyze(S.badusb_flash_drive())
        msg = P.event(Topic.DEVICE_ANALYZED, assessment)
        assert msg["type"] == P.EVENT
        assert msg["topic"] == Topic.DEVICE_ANALYZED
        assert msg["payload"]["score"] == assessment.score
        assert msg["payload"]["device"]["vid_pid"] == assessment.device.vid_pid

    def test_parse_command_accepts_valid(self):
        assert P.parse_command('{"cmd": "allow", "devpath": "4-2"}') == {
            "cmd": "allow", "devpath": "4-2"}
        assert P.parse_command('{"cmd": "snapshot"}') == {
            "cmd": "snapshot", "devpath": ""}

    def test_parse_command_rejects_junk(self):
        assert P.parse_command("not json") is None
        assert P.parse_command('{"cmd": "rm -rf"}') is None
        assert P.parse_command('{"cmd": "allow"}') is None   # no devpath


# -- server / client --------------------------------------------------------
def _wait(predicate, timeout=2.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def _collect(client, want, timeout=2.0):
    """Read messages until `want(msg)` is true; return that message or None."""
    client._sock.settimeout(timeout)
    end = time.monotonic() + timeout
    for msg in client.messages():
        if want(msg):
            return msg
        if time.monotonic() > end:
            break
    return None


@pytest.fixture
def server(tmp_path):
    bus = EventBus()
    path = tmp_path / "usbsanity.sock"
    # Own this process's uid so a same-process client is an allowed commander.
    srv = EventServer(bus, socket_path=path, owner_uid=os.getuid(),
                      snapshot=lambda: [{"devpath": "4-2", "vid_pid": "dead:beef",
                                         "label": "Held Thing", "reason": "held"}])
    srv.start()
    yield srv, bus, path
    srv.stop()


class TestServer:
    def test_hello_and_snapshot_on_connect(self, server):
        srv, bus, path = server
        with EventClient(path).connect(timeout=2) as client:
            hello = _collect(client, lambda m: m.get("type") == P.HELLO)
            assert hello["protocol"] == P.PROTOCOL_VERSION
            snap = _collect(client, lambda m: m.get("type") == P.SNAPSHOT)
            assert snap["held"][0]["devpath"] == "4-2"

    def test_events_reach_a_connected_ui(self, server):
        srv, bus, path = server
        with EventClient(path).connect(timeout=2) as client:
            assert _wait(lambda: srv.clients >= 1)
            assessment = analyze(S.badusb_flash_drive())
            bus.publish(Topic.DEVICE_ANALYZED, assessment)
            msg = _collect(client, lambda m: m.get("topic") == Topic.DEVICE_ANALYZED)
            assert msg is not None
            assert msg["payload"]["verdict"] == assessment.verdict.value

    def test_allow_command_becomes_a_user_command(self, server):
        srv, bus, path = server
        seen = []
        bus.subscribe(Topic.USER_COMMAND, lambda e: seen.append(e.payload))
        with EventClient(path).connect(timeout=2) as client:
            assert _wait(lambda: srv.clients >= 1)
            client.allow("4-2")
            assert _wait(lambda: seen)
            assert seen[0] == {"action": "allow", "devpath": "4-2"}

    def test_snapshot_can_be_re_requested(self, server):
        srv, bus, path = server
        with EventClient(path).connect(timeout=2) as client:
            assert _wait(lambda: srv.clients >= 1)
            _collect(client, lambda m: m.get("type") == P.SNAPSHOT)  # the first one
            client.request_snapshot()
            again = _collect(client, lambda m: m.get("type") == P.SNAPSHOT)
            assert again["held"][0]["devpath"] == "4-2"

    def test_a_junk_command_is_refused_not_obeyed(self, server):
        srv, bus, path = server
        seen = []
        bus.subscribe(Topic.USER_COMMAND, lambda e: seen.append(e.payload))
        with EventClient(path).connect(timeout=2) as client:
            assert _wait(lambda: srv.clients >= 1)
            client._sock.sendall(b'{"cmd": "format_disk"}\n')
            err = _collect(client, lambda m: m.get("type") == P.ERROR)
            assert err is not None
            assert not seen

    def test_socket_is_not_world_accessible(self, server):
        srv, bus, path = server
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert not (mode & stat.S_IRWXO)   # nothing for "other"

    def test_stop_removes_the_socket(self, server):
        srv, bus, path = server
        assert path.exists()
        srv.stop()
        assert not path.exists()


class TestCommandAuthorization:
    def test_a_non_owner_non_root_peer_cannot_command(self, tmp_path):
        """owner_uid=None means only root commands; this process is not root,
        so its command must be refused and must not reach the bus."""
        assert os.getuid() != 0, "run this test as a normal user"
        bus = EventBus()
        seen = []
        bus.subscribe(Topic.USER_COMMAND, lambda e: seen.append(e.payload))
        srv = EventServer(bus, socket_path=tmp_path / "s.sock", owner_uid=None)
        srv.start()
        try:
            with EventClient(tmp_path / "s.sock").connect(timeout=2) as client:
                assert _wait(lambda: srv.clients >= 1)
                client.allow("4-2")
                err = _collect(client, lambda m: m.get("type") == P.ERROR)
                assert err is not None
                time.sleep(0.1)
                assert not seen
        finally:
            srv.stop()
