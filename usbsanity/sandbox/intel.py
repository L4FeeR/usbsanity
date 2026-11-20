"""M5 -- what a decoded payload tells you beyond "it was hostile".

Two things an operator needs the moment an injection is caught, and which
the transcript already contains:

  *Where does it call home?*  The URLs, addresses and paths in the payload
  are the indicators you block at the firewall and search for on every other
  machine. They are also what M9 will carry into an incident report, which is
  why they come out as structured values rather than being left inside a
  string for someone to copy by eye.

  *Who was it written for?*  A payload that opens the Windows Run dialog and
  calls PowerShell, landing on a Linux laptop, failed -- and that is worth
  knowing, both because the risk was lower than it looks and because it tells
  you the device was aimed at someone else.
"""

import re
from collections import Counter
from dataclasses import dataclass

# Conservative on purpose. A bare-domain regex that accepts anything with a
# dot in it will happily report "powershell.exe" and "a.ps1" as domains,
# which is worse than reporting nothing.
# `[` and `]` are excluded because the transcript spells non-printing keys
# as `[ENTER]`, and a URL at the end of a line would otherwise swallow it.
_URL = re.compile(r"\bhttps?://[^\s'\"|;)<>\[\]]+", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST_PORT = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9.-]*\.[a-z]{2,})"
                        r"[\s:]+(\d{2,5})\b", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                     r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|site|online|tk|cc|co)\b",
                     re.IGNORECASE)
_UNIX_PATH = re.compile(r"(?:^|[\s'\"=])((?:~|/(?:etc|root|home|tmp|var|usr|opt))"
                        r"[\w./~-]*)", re.IGNORECASE)
_WIN_PATH = re.compile(r"\b[a-z]:\\\\?[\w\\ .$-]+|%\w+%\\[\w\\ .-]+", re.IGNORECASE)

# Paths that mean credential theft rather than ordinary file access, kept
# here so the IOC list leads with the ones that matter.
SENSITIVE = ("/etc/shadow", "/etc/passwd", ".ssh", ".aws", ".docker",
             ".kube", "credentials", "id_rsa", "lsass", "sam")


@dataclass(slots=True, frozen=True)
class Ioc:
    """One indicator worth blocking, hunting for, or putting in a report."""

    kind: str        # "url" | "ipv4" | "domain" | "host:port" | "path"
    value: str
    sensitive: bool = False

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value,
                "sensitive": self.sensitive}


def extract_iocs(*texts: str) -> list[Ioc]:
    """Pull indicators out of a payload and every layer decoded from it.

    Ordered by how actionable they are -- a URL you can block today comes
    before a path you can only grep for -- and deduplicated, because the same
    address usually appears in both the encoded and the decoded form of a
    payload and reporting it twice helps nobody.
    """
    found: dict[tuple[str, str], Ioc] = {}

    def add(kind: str, value: str) -> None:
        value = value.strip().rstrip(".,;)'\"")
        if not value:
            return
        sensitive = any(s in value.lower() for s in SENSITIVE)
        found.setdefault((kind, value), Ioc(kind, value, sensitive))

    for text in texts:
        if not text:
            continue
        for m in _URL.finditer(text):
            add("url", m.group(0))
        for m in _HOST_PORT.finditer(text):
            add("host:port", f"{m.group(1)}:{m.group(2)}")
        for m in _IPV4.finditer(text):
            octets = m.group(0).split(".")
            if all(o.isdigit() and int(o) < 256 for o in octets):
                add("ipv4", m.group(0))
        for m in _DOMAIN.finditer(text):
            add("domain", m.group(0))
        for m in _UNIX_PATH.finditer(text):
            add("path", m.group(1))
        for m in _WIN_PATH.finditer(text):
            add("path", m.group(0))

    order = {"url": 0, "host:port": 1, "ipv4": 2, "domain": 3, "path": 4}
    return sorted(found.values(),
                  key=lambda i: (not i.sensitive, order.get(i.kind, 9), i.value))


# -- which operating system was this written for? --------------------------
# Weighted because the signals differ wildly in strength: GUI+r does nothing
# outside Windows, while `curl` now ships with all three.
_SIGNALS: dict[str, tuple[tuple[str, int], ...]] = {
    "Windows": (
        (r"\[GUI\+r\]", 10), (r"powershell|pwsh\b", 6), (r"cmd\.exe|cmd /c", 6),
        (r"-enc\b|-encodedcommand", 5), (r"\breg add\b|schtasks", 5),
        (r"%appdata%|%temp%|%userprofile%", 5), (r"\b[a-z]:\\\\?", 4),
        (r"set-mppreference|invoke-webrequest|\biwr\b|\biex\b", 5),
        (r"frombase64string|-windowstyle", 4),
    ),
    "Linux": (
        (r"\[CTRL\+ALT\+t\]", 10), (r"/bin/(ba|z|k)?sh\b", 7),
        (r"\bcrontab\b|systemctl", 6), (r"/etc/(shadow|passwd|cron)", 6),
        (r"\bapt(-get)?\b|\bpacman\b|\byum\b|\bdnf\b", 5),
        (r"\bchmod\b|\bsudo\b", 3), (r"\.bashrc|\.zshrc", 4),
        (r"\bgnome-terminal\b|\bxterm\b", 5),
    ),
    "macOS": (
        (r"\[GUI\+SPACE\]", 8), (r"\bosascript\b", 9), (r"\blaunchctl\b", 8),
        (r"/Users/", 5), (r"\bopen -a\b", 5), (r"\bbrew\b", 4),
        (r"\bdefaults write\b", 5),
    ),
}
_COMPILED_SIGNALS = {
    os: tuple((re.compile(p, re.IGNORECASE), w) for p, w in sigs)
    for os, sigs in _SIGNALS.items()
}


@dataclass(slots=True)
class Target:
    """Which OS the payload was written for, and what gave it away."""

    name: str = "unknown"
    score: int = 0
    evidence: tuple[str, ...] = ()

    @property
    def known(self) -> bool:
        return self.name != "unknown"

    def to_dict(self) -> dict:
        return {"name": self.name, "score": self.score,
                "evidence": list(self.evidence)}


def infer_target(*texts: str) -> Target:
    """Guess the payload's intended operating system from its idioms."""
    scores: Counter[str] = Counter()
    evidence: dict[str, list[str]] = {}

    for text in texts:
        if not text:
            continue
        for os_name, signals in _COMPILED_SIGNALS.items():
            for rx, weight in signals:
                match = rx.search(text)
                if match is None:
                    continue
                scores[os_name] += weight
                evidence.setdefault(os_name, [])
                if match.group(0) not in evidence[os_name]:
                    evidence[os_name].append(match.group(0))

    if not scores:
        return Target()
    name, score = scores.most_common(1)[0]
    # A near-tie means the idioms contradict each other, which is not a
    # finding about the payload so much as an admission we cannot tell.
    runner_up = scores.most_common(2)[1][1] if len(scores) > 1 else 0
    if score < 6 or score - runner_up < 3:
        return Target(name="unknown", score=score,
                      evidence=tuple(evidence.get(name, [])[:4]))
    return Target(name=name, score=score,
                  evidence=tuple(evidence.get(name, [])[:4]))
