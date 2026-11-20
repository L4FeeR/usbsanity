"""Desktop notification transport.

The awkward part is not sending a notification, it is sending it to the right
place. USBSanity's daemon runs as root (it has to -- it writes to sysfs), but
the notification daemon the user actually sees is mako/dunst running on their
*session* bus, owned by their uid. A plain `notify-send` from root talks to
root's own bus, where nothing is listening, and the alert vanishes silently.

So this module finds the logged-in user's session bus, then runs notify-send
as that user with the right DBUS_SESSION_BUS_ADDRESS.
"""

import os
import pwd
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..core.log import get_logger

log = get_logger("notify.desktop")

NOTIFY_SEND = shutil.which("notify-send")
RUN_USER = Path("/run/user")
# Below this, a uid is a system account (systemd, greeter, ...) with no human
# in front of it. Notifying those is pointless noise.
MIN_HUMAN_UID = 1000


@dataclass(slots=True, frozen=True)
class Session:
    """One logged-in user we can reach with a notification."""

    uid: int
    username: str
    bus_address: str

    @property
    def runtime_dir(self) -> str:
        return f"{RUN_USER}/{self.uid}"


def _session_for(uid: int) -> Session | None:
    """Build a Session for one uid, if that uid has a live session bus."""
    socket = RUN_USER / str(uid) / "bus"
    if not socket.exists():
        return None
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        return None
    return Session(uid=uid, username=username, bus_address=f"unix:path={socket}")


def find_sessions(preferred_user: str = "") -> list[Session]:
    """Every graphical session we should deliver alerts to.

    Ordinarily this is exactly one user. It is a list because a shared
    workstation can have several logged in at once, and a USB alert concerns
    all of them equally.
    """
    if preferred_user:
        try:
            return [s for s in (_session_for(pwd.getpwnam(preferred_user).pw_uid),) if s]
        except KeyError:
            log.warning("notify.user %r does not exist; falling back to autodetect",
                        preferred_user)

    # Not root: we are already the user, and their own env is authoritative
    # (it carries the bus address even in exotic setups).
    if os.geteuid() != 0:
        uid = os.getuid()
        env_bus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        if env_bus:
            try:
                username = pwd.getpwuid(uid).pw_name
            except KeyError:
                username = str(uid)
            return [Session(uid=uid, username=username, bus_address=env_bus)]
        return [s for s in (_session_for(uid),) if s]

    # Root: the invoking user under sudo is the best guess, then anyone else
    # with a session bus open.
    found: list[Session] = []
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid and sudo_uid.isdigit():
        session = _session_for(int(sudo_uid))
        if session:
            found.append(session)

    if not RUN_USER.is_dir():
        return found
    for entry in sorted(RUN_USER.iterdir()):
        if not entry.name.isdigit():
            continue
        uid = int(entry.name)
        if uid < MIN_HUMAN_UID or any(s.uid == uid for s in found):
            continue
        session = _session_for(uid)
        if session:
            found.append(session)
    return found


def _demotion(session: Session) -> dict[str, object]:
    """subprocess kwargs that run the child as the target user.

    Required, not cosmetic: /run/user/<uid>/bus is mode 0700 and the bus
    authenticates its peer by uid, so root cannot simply point at the socket.

    Done with subprocess's own `user`/`group` arguments rather than a
    `preexec_fn`. Notifications are sent from a worker thread, and arbitrary
    Python running between fork and exec in a threaded process can deadlock on
    a lock held by another thread -- `user=` is implemented in C, after fork,
    with no such hazard. Every lookup that could block happens here, in the
    parent.
    """
    if os.geteuid() != 0 or session.uid == 0:
        return {}
    entry = pwd.getpwuid(session.uid)
    return {
        "user": session.uid,
        "group": entry.pw_gid,
        "extra_groups": os.getgrouplist(session.username, entry.pw_gid),
    }


def send(session: Session, summary: str, body: str, *, urgency: str = "normal",
         icon: str = "drive-removable-media-usb", timeout_ms: int = 0,
         replace_id: int = 0, app_name: str = "USBSanity") -> int | None:
    """Post one notification. Returns the server's id, for later replacement.

    Never raises: a missing notify-send or a dead session bus is a degraded
    desktop, not a reason to take a security daemon down.
    """
    if NOTIFY_SEND is None:
        log.debug("notify-send not installed; desktop alerts disabled")
        return None

    argv = [
        NOTIFY_SEND,
        f"--app-name={app_name}",
        f"--urgency={urgency}",
        f"--icon={icon}",
        f"--expire-time={timeout_ms}",
        "--print-id",
        # Lets the compositor and any rule-based filtering recognise us.
        "--hint=string:category:device.added",
        "--hint=string:desktop-entry:usbsanity",
    ]
    if replace_id:
        argv.append(f"--replace-id={replace_id}")
    argv += [summary, body]

    env = {
        "DBUS_SESSION_BUS_ADDRESS": session.bus_address,
        "XDG_RUNTIME_DIR": session.runtime_dir,
        "HOME": pwd.getpwuid(session.uid).pw_dir,
        "USER": session.username,
        "LOGNAME": session.username,
        "PATH": "/usr/local/bin:/usr/bin:/bin",
    }

    try:
        result = subprocess.run(
            argv, env=env, timeout=5, capture_output=True, text=True,
            check=False, **_demotion(session),
        )
    except (OSError, subprocess.SubprocessError, KeyError) as exc:
        log.debug("notify-send failed for %s: %s", session.username, exc)
        return None

    if result.returncode != 0:
        log.debug("notify-send exited %d for %s: %s",
                  result.returncode, session.username, result.stderr.strip())
        return None

    out = result.stdout.strip()
    return int(out) if out.isdigit() else None
