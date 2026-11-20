"""Keystroke stream -> transcript, timing statistics, and intent.

Two independent questions are answered here, and keeping them independent is
the point:

  *How* was it typed?  Timing alone. A Rubber Ducky's default inter-key delay
  is a few milliseconds, which is an order of magnitude past a human's best,
  and its gaps are near-identical because a microcontroller has no fingers.
  This catches a payload we have never seen before, in any language.

  *What* was typed?  Content alone. A payload that opens a Run dialog and
  pipes a remote script into PowerShell is hostile whether it arrived at
  2000 wpm or was tapped out by hand.

Either one is enough to condemn a device, so a slow, patient injector and a
fast, novel one both get caught.
"""

import math
import re
from dataclasses import dataclass

from ..core.models import Finding, Keystroke, Severity
from .keymap import CHARS, MODIFIERS, NAMED, key_name, order_modifiers

# A human sustaining this is a world-record holder; a microcontroller reaches
# it without trying. The configured threshold is checked against this too.
HUMAN_CEILING_WPM = 400.0
# Below this many keys the statistics mean nothing and we say nothing.
MIN_SAMPLE = 12
# Coefficient of variation of the gaps between keys. Human typing lands
# around 0.35-0.8; a scripted injector is typically under 0.05 because every
# gap is the same firmware delay.
MECHANICAL_CV = 0.15


def decode(code: int, modifiers: set[str]) -> tuple[str, str]:
    """One keycode plus held modifiers -> (character, human label).

    The character is "" for anything that does not produce text, including a
    printable key held with ctrl or gui -- `GUI+r` types nothing, it opens
    the Run dialog, and recording it as the letter "r" would hide the attack.
    """
    shifted = "SHIFT" in modifiers
    commanding = bool(modifiers & {"CTRL", "ALT", "GUI"})
    ordered = order_modifiers(modifiers)

    if code in CHARS:
        char = CHARS[code][1 if shifted else 0]
        if commanding:
            # A chord, not text. Spell the base key unshifted so "CTRL+c" is
            # not rendered "CTRL+C" and confused with "CTRL+SHIFT+c".
            base = CHARS[code][0]
            return "", "+".join((*ordered, base))
        return char, char

    if code in NAMED:
        label = NAMED[code]
        return "", "+".join((*ordered, label)) if ordered else label

    if code in MODIFIERS:
        return "", ""       # the modifier itself is carried on the next key

    return "", "+".join((*ordered, key_name(code))) if ordered else key_name(code)


def transcribe(keystrokes: list[Keystroke]) -> str:
    """Render the capture the way the attack tooling wrote it.

    Runs of plain text stay inline so the payload is readable as a command
    line; anything that is not text becomes a bracketed token on its own.
    That is close enough to Ducky Script that an operator can read a
    transcript and recognise the payload they are looking at.
    """
    out: list[str] = []
    run: list[str] = []
    for k in keystrokes:
        if k.char:
            run.append(k.char)
            continue
        if not k.label:
            continue
        if run:
            out.append("".join(run))
            run = []
        out.append(f"[{k.label}]")
        if k.label.endswith("ENTER"):
            out.append("\n")
    if run:
        out.append("".join(run))
    return "".join(out).strip()


# Chords worth explaining in a timeline. Only the ones whose meaning is not
# obvious from the key itself -- a reader knows what ENTER does.
ANNOTATIONS: dict[str, str] = {
    "GUI+r": "opens the Windows Run dialog",
    "CTRL+ALT+t": "opens a terminal",
    "GUI+t": "opens a terminal (Hyprland, KDE and others)",
    "GUI+ENTER": "opens a terminal (tiling window managers)",
    "ALT+F2": "opens the run-command dialog",
    "ALT+F9": "minimises the window, to hide what follows",
    "GUI+SHIFT+ENTER": "opens an elevated prompt",
    "ENTER": "executes the line",
    "CTRL+c": "interrupts",
    "GUI": "opens the launcher",
}


@dataclass(slots=True)
class Step:
    """One line of a payload timeline: a run of text, or a single key."""

    offset: float          # seconds from the first keystroke
    kind: str              # "text" or "key"
    text: str              # the typed run, or the key label
    keys: int              # how many keystrokes this step covers
    note: str = ""         # what the key does, for the non-obvious ones


def timeline(keystrokes: list[Keystroke]) -> list[Step]:
    """Group a keystroke stream into readable steps.

    Consecutive printable characters collapse into one line of text -- nobody
    needs to read a payload one letter per row -- while every non-printing
    key stays on its own line, because ENTER is where a typed string becomes
    a command that ran, and that moment should be impossible to miss.
    """
    steps: list[Step] = []
    run: list[str] = []
    run_at = 0.0

    def flush() -> None:
        if run:
            steps.append(Step(offset=run_at, kind="text", text="".join(run),
                              keys=len(run)))
            run.clear()

    for k in keystrokes:
        if k.char:
            if not run:
                run_at = k.offset
            run.append(k.char)
            continue
        if not k.label:
            continue
        flush()
        steps.append(Step(offset=k.offset, kind="key", text=k.label, keys=1,
                          note=ANNOTATIONS.get(k.label, "")))
    flush()
    return steps


# A gap longer than this is a pause, not part of the typing rhythm.
PAUSE_GAP = 1.0


def streams(keystrokes: list[Keystroke]) -> list[list[Keystroke]]:
    """Split a capture by the input node each key came from.

    A device can expose several keyboards, and an attack tool may type into
    more than one at once. Merged, two copies of `/dev/tcp` read as
    `//deevv//ttccpp` and their gaps look ragged and human; apart, each is a
    clean command at a machine's rhythm.
    """
    by_source: dict[str, list[Keystroke]] = {}
    for k in keystrokes:
        by_source.setdefault(k.source, []).append(k)
    return list(by_source.values())


def stream_timing(keystrokes: list[Keystroke]) -> Timing:
    """The most machine-like rhythm among the device's input nodes.

    One node typing at 2000 wpm condemns the device however the others
    behave, so the fastest significant stream is the one that counts.
    """
    parts = [timing_of(s) for s in streams(keystrokes)]
    if len(parts) <= 1:
        return parts[0] if parts else timing_of(keystrokes)
    significant = [t for t in parts if t.significant]
    return max(significant or parts, key=lambda t: (t.wpm, -t.interval_cv))


def transcribe_streams(keystrokes: list[Keystroke]) -> str:
    """One transcript line per input node, so they cannot garble each other."""
    lines: list[str] = []
    for text in (transcribe(s) for s in streams(keystrokes)):
        if text and text not in lines:     # the same payload on two nodes
            lines.append(text)
    return "\n".join(lines)


@dataclass(slots=True)
class Timing:
    """How the typing was paced, independent of what it said."""

    duration: float = 0.0
    wpm: float = 0.0
    interval_cv: float = 0.0
    sample: int = 0

    @property
    def significant(self) -> bool:
        return self.sample >= MIN_SAMPLE

    @property
    def superhuman(self) -> bool:
        return self.significant and self.wpm > HUMAN_CEILING_WPM

    @property
    def mechanical(self) -> bool:
        """Gaps too regular to have come from fingers."""
        return self.significant and 0.0 < self.interval_cv < MECHANICAL_CV


def timing_of(keystrokes: list[Keystroke]) -> Timing:
    """Typing rate and rhythm.

    Rate is measured over the gaps rather than over the wall-clock window, so
    a device that waits three seconds for the desktop to settle and then
    dumps its payload is judged on the dump, not on the average.
    """
    if len(keystrokes) < 2:
        return Timing(sample=len(keystrokes))

    duration = keystrokes[-1].offset - keystrokes[0].offset
    gaps = [
        b.offset - a.offset
        for a, b in zip(keystrokes, keystrokes[1:])
        if b.offset > a.offset
    ]
    if not gaps:
        # Every key landed on the same timestamp: a single HID report burst.
        # That is as mechanical as it gets, and dividing by it would explode.
        return Timing(duration=duration, wpm=float("inf"), interval_cv=0.0,
                      sample=len(keystrokes))

    # Pauses are the script's DELAY lines, or a person thinking. Either way
    # they say nothing about how fast the keys themselves arrive, and left in
    # they swamp both numbers: three one-second DELAYs between lines made a
    # NetHunter payload read as 204 wpm with "human" variation.
    burst = [g for g in gaps if g <= PAUSE_GAP] or gaps
    mean = sum(burst) / len(burst)
    variance = sum((g - mean) ** 2 for g in burst) / len(burst)
    cv = math.sqrt(variance) / mean if mean > 0 else 0.0
    # Five characters per word is the standard definition.
    wpm = (60.0 / mean) / 5.0

    return Timing(duration=duration, wpm=wpm, interval_cv=cv,
                  sample=len(keystrokes))


# ---------------------------------------------------------------------------
# Content. Each pattern is one observable behaviour, weighted by how little
# innocent explanation it has.
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Pattern:
    id: str
    title: str
    severity: Severity
    weight: int
    regex: str
    detail: str
    attack: tuple[str, ...] = ()


PATTERNS: tuple[Pattern, ...] = (
    Pattern("hid.run_dialog", "Opened the Windows Run dialog", Severity.HIGH, 25,
            r"\[GUI\+r\]",
            "GUI+r is the opening line of nearly every Ducky payload: it is "
            "the shortest path from a keyboard to an arbitrary command.",
            ("T1059",)),
    Pattern("hid.terminal_hotkey", "Opened a terminal by hotkey", Severity.HIGH, 22,
            r"\[CTRL\+ALT\+t\]|\[GUI\+SHIFT\+ENTER\]|\[GUI\+t\]|\[GUI\+ENTER\]"
            r"|\[ALT\+F2\]",
            "A shortcut that spawns a shell, typed by the device itself.",
            ("T1059.004",)),
    Pattern("hid.powershell", "Invoked PowerShell", Severity.HIGH, 25,
            r"powershell|pwsh\b",
            "PowerShell is the standard execution vehicle for HID payloads "
            "on Windows.",
            ("T1059.001",)),
    Pattern("hid.hidden_window", "Asked for a hidden window", Severity.CRITICAL, 30,
            r"-w\s+hidden|-windowstyle\s+hidden|-nop\b|-noprofile",
            "Nothing legitimate typed at a keyboard needs to hide its own "
            "window from the person typing.",
            ("T1564.003",)),
    Pattern("hid.encoded_command", "Passed a base64-encoded command", Severity.CRITICAL, 32,
            r"-enc\b|-encodedcommand|base64\s+-d|base64\s+--decode|frombase64string",
            "Encoding exists here to defeat the person reading the screen.",
            ("T1027",)),
    Pattern("hid.exec_policy", "Disabled the script execution policy", Severity.HIGH, 22,
            r"-ep\s+bypass|-executionpolicy\s+bypass|set-executionpolicy",
            "Turns off the guard that would have stopped the next stage.",
            ("T1562.001",)),
    Pattern("hid.remote_fetch", "Downloaded code from the network", Severity.CRITICAL, 30,
            r"(iwr|invoke-webrequest|invoke-expression|iex|curl|wget)\b.{0,80}https?://"
            r"|https?://\S+\s*\|\s*(ba)?sh",
            "Pulling a second stage from the network is the whole point of a "
            "payload small enough to type.",
            ("T1105",)),
    Pattern("hid.pipe_to_shell", "Piped downloaded content into a shell", Severity.CRITICAL, 34,
            r"\|\s*(ba|z|k)?sh\b|\|\s*iex|\|\s*python[0-9.]*\b",
            "Code goes from the network into an interpreter without ever "
            "touching a file an operator could inspect.",
            ("T1059.004", "T1105")),
    Pattern("hid.reverse_shell", "Opened a reverse shell", Severity.CRITICAL, 35,
            r"\bnc\b.{0,30}-e\b|ncat\b.{0,30}-e\b|/dev/tcp/|socat\b.{0,20}exec",
            "Hands interactive control of the machine to a remote address.",
            ("T1059.004", "T1571")),
    Pattern("hid.defender_tamper", "Tampered with endpoint defences", Severity.CRITICAL, 32,
            r"set-mppreference|disablerealtimemonitoring|add-mppreference|"
            r"systemctl\s+(stop|disable)\s+\S*(clam|falcon|auditd)",
            "Disarming the defences before the payload lands.",
            ("T1562.001",)),
    Pattern("hid.persistence", "Installed persistence", Severity.HIGH, 26,
            r"crontab\b|schtasks\b|reg\s+add\b.{0,60}\\run|systemctl\s+enable|"
            r"\.bashrc|\.zshrc|autostart",
            "Arranges to run again after the device is unplugged.",
            ("T1547.001", "T1053")),
    Pattern("hid.credential_access", "Reached for credentials", Severity.CRITICAL, 30,
            r"/etc/shadow|\.ssh/id_|\.aws/credentials|mimikatz|lazagne|"
            r"lsass|\.docker/config\.json",
            "Went straight for secrets on disk.",
            ("T1552.001",)),
    Pattern("hid.privilege", "Attempted privilege escalation", Severity.HIGH, 20,
            r"\bsudo\s|\brunas\b|start-process.{0,40}runas|pkexec\b",
            "Asked for more authority than the session had.",
            ("T1548",)),
    Pattern("hid.destructive", "Issued a destructive command", Severity.CRITICAL, 35,
            r"rm\s+-rf\s+/|mkfs\.|dd\s+if=/dev/(zero|urandom)\s+of=/dev/|"
            r"format\s+c:|cipher\s+/w",
            "Data destruction, typed by a device that was plugged in seconds "
            "ago.",
            ("T1485",)),
    Pattern("hid.script_write", "Wrote and executed a file", Severity.HIGH, 22,
            r"chmod\s+\+x|>\s*/tmp/\S+|out-file|set-content",
            "Stages a payload on disk and makes it runnable.",
            ("T1059",)),
)

_COMPILED = tuple(
    (p, re.compile(p.regex, re.IGNORECASE | re.DOTALL)) for p in PATTERNS
)


# Findings that come from rhythm rather than content. The distinction
# decides the verdict: rhythm identifies the *typist*, content only describes
# the text, and a human may legitimately type something alarming.
TIMING_FINDING_IDS = frozenset({"hid.injection_rate", "hid.mechanical_rhythm"})


def intent_findings(transcript: str) -> list[Finding]:
    """Every hostile behaviour visible in the transcript."""
    found: list[Finding] = []
    for pattern, rx in _COMPILED:
        match = rx.search(transcript)
        if match is None:
            continue
        found.append(Finding(
            id=pattern.id,
            title=pattern.title,
            severity=pattern.severity,
            detail=f"{pattern.detail} Matched: {match.group(0)[:60]!r}",
            weight=pattern.weight,
            attack=list(pattern.attack),
        ))
    return found


def timing_findings(timing: Timing, wpm_threshold: float) -> list[Finding]:
    """Findings that come from the rhythm alone, whatever was typed."""
    found: list[Finding] = []
    if not timing.significant:
        return found

    if timing.wpm > wpm_threshold:
        rate = "unbounded" if math.isinf(timing.wpm) else f"{timing.wpm:.0f} wpm"
        found.append(Finding(
            id="hid.injection_rate",
            title=f"Typed at {rate}",
            severity=Severity.CRITICAL,
            detail=(f"Sustained {rate} over {timing.sample} keystrokes. The "
                    f"configured human ceiling is {wpm_threshold:.0f} wpm; the "
                    f"fastest recorded humans do not hold 250."),
            weight=40,
            attack=["T1200"],
        ))

    if timing.mechanical:
        found.append(Finding(
            id="hid.mechanical_rhythm",
            title="Keystroke timing is machine-regular",
            severity=Severity.HIGH,
            detail=(f"Inter-key gaps vary by only {timing.interval_cv:.1%} across "
                    f"{timing.sample} keystrokes. Human typing varies by 35% or "
                    f"more. This is a fixed firmware delay, and it catches an "
                    f"injector that deliberately types slowly to stay under a "
                    f"rate threshold."),
            weight=30,
            attack=["T1200"],
        ))
    return found
