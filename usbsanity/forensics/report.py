"""Turn one incident into a report a person can read, file or hand over.

Two formats from the same data: Markdown for people (it prints, renders on
any forge and pastes into a project report), JSON for tools. Both end with
an evidence section -- the raw audit records the report was built from and a
SHA-256 over them -- so anyone holding the original `events.jsonl` can check
that the report says what the log says.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__
from .timeline import Incident, describe

CAPTURE_SLACK = 120.0   # seconds either side of an incident to look for a capture


def canonical(rec: dict[str, Any]) -> str:
    """The one serialisation the evidence hash is computed over."""
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str)


def records_digest(records: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for rec in records:
        h.update(canonical(rec).encode())
        h.update(b"\n")
    return h.hexdigest()


def file_digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def find_capture(incident: Incident, captures_dir: Path | None) -> Path | None:
    """The cage's full keystroke capture for this incident, if one was kept.

    Trusts the `sandbox.capture` record first. Logs written before that
    record existed are matched by device uid and time instead.
    """
    if incident.capture_path:
        p = Path(incident.capture_path)
        if p.is_file():
            return p
        if captures_dir is not None and (captures_dir / p.name).is_file():
            return captures_dir / p.name   # log copied off-box with its captures
    if captures_dir is None or not captures_dir.is_dir():
        return None
    lo, hi = incident.start - CAPTURE_SLACK, incident.end + CAPTURE_SLACK
    for path in sorted(captures_dir.glob("*.json"), reverse=True):
        try:
            if not lo <= path.stat().st_mtime <= hi:
                continue
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if (data.get("device") or {}).get("uid") == incident.uid:
            return path
    return None


def build_report(incident: Incident, system: list[dict[str, Any]] | None = None,
                 log_path: Path | None = None,
                 captures_dir: Path | None = None) -> dict[str, Any]:
    """Everything a renderer needs, as plain data. Also the JSON format."""
    capture = find_capture(incident, captures_dir)
    capture_data = None
    if capture is not None:
        try:
            capture_data = json.loads(capture.read_text())
        except (OSError, json.JSONDecodeError):
            capture_data = None

    # The daemon/gate state the device arrived into: the last system record
    # before it was detected says whether the gate was even enforcing.
    context = [r for r in (system or []) if r["ts"] <= incident.start][-3:]

    return {
        "report": {
            "tool": f"usbsanity {__version__}",
            "generated": time.time(),
            "host": socket.gethostname(),
        },
        "incident": incident.summary(),
        "profile": incident.profile,
        "assessment": incident.assessment,
        "decision": incident.decision,
        "sandbox": incident.sandbox,
        "storage": incident.storage,
        "findings": incident.findings,
        "actions": incident.actions,
        "context": context,
        "capture": {
            "path": str(capture) if capture else None,
            "sha256": file_digest(capture) if capture else None,
            "keystrokes": len(capture_data.get("keystrokes") or []) if capture_data else None,
            "duration": capture_data.get("duration") if capture_data else None,
            "iocs": capture_data.get("iocs") if capture_data else None,
            "target": capture_data.get("target") if capture_data else None,
        },
        "evidence": {
            "log": str(log_path) if log_path else None,
            "log_sha256": file_digest(log_path) if log_path else None,
            "records": len(incident.records),
            "records_sha256": records_digest(incident.records),
            "hash_method": "sha256 over each record as sorted-key compact JSON + '\\n'",
        },
        "records": incident.records,
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str) + "\n"


# -- markdown ---------------------------------------------------------------
def _ts(epoch: float | None) -> str:
    if epoch is None:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))


def _cell(value: Any) -> str:
    """Safe inside a Markdown table cell. Device strings are attacker-chosen,
    so pipes and newlines are neutralised rather than trusted."""
    text = "—" if value in (None, "", []) else str(value)
    # Backticks become quotes rather than escapes: a backslash is literal
    # inside a code span, so `\`` would still close it. `\|` is the one
    # escape GFM honours inside table cells, code spans included.
    return (text.replace("`", "'").replace("|", "\\|")
                .replace("\r", " ").replace("\n", " "))


def _fence(text: str, lang: str = "") -> str:
    """A code block that cannot be closed early by backticks inside `text`
    -- an injected payload is exactly the kind of text that would try."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{text}\n{ticks}"


OUTCOME_TEXT = {
    "blocked": "**Blocked** — the device was cut off and never got a driver.",
    "authorized": "**Authorized** — the device was allowed to work.",
    "held": "**Held** — the device stayed frozen at the gate, waiting for a decision.",
    "observed": "**Observed only** — the daemon was not enforcing; the device "
                "worked normally while it was analysed.",
}


def render_markdown(report: dict[str, Any]) -> str:
    inc = report["incident"]
    out: list[str] = []
    w = out.append

    w(f"# USBSanity incident report — {_cell(inc['label'])}\n")
    w(f"Incident #{inc['number']} · generated {_ts(report['report']['generated'])} "
      f"on `{_cell(report['report']['host'])}` by {report['report']['tool']}\n")

    w("## Summary\n")
    w(OUTCOME_TEXT.get(inc["outcome"], inc["outcome"]) + "\n")
    w("| | |\n|---|---|")
    w(f"| Device | {_cell(inc['label'])} |")
    w(f"| USB id | {_cell(inc['vid_pid'])} |")
    w(f"| Port | {_cell(inc['devpath'])} |")
    w(f"| Device uid | `{_cell(inc['uid'])}` |")
    w(f"| First seen | {_ts(inc['start'])} |")
    w(f"| Last seen | {_ts(inc['end'])}"
      f"{' (unplugged)' if inc['removed'] else ' (still attached when the log ends)'} |")
    w(f"| Risk score | {_cell(inc['score'])}{'/100' if inc['score'] is not None else ''} |")
    w(f"| Worst verdict | {_cell((inc['verdict'] or '').upper())} |")
    w(f"| Outcome | {_cell(inc['outcome'])} |")
    if inc["attack"]:
        w(f"| MITRE ATT&CK | {_cell(', '.join(inc['attack']))} |")
    w("")

    prof = report.get("profile")
    if prof:
        w("## What the device declared\n")
        w(f"Classes: {_cell(prof.get('classes'))}\n")
        ifaces = prof.get("interfaces") or []
        if ifaces:
            for i in ifaces:
                w(f"- {_cell(i)}")
            w("")
        if prof.get("error"):
            w(f"Descriptor read error: {_cell(prof['error'])}\n")

    findings = report.get("findings") or []
    w("## Why — findings\n")
    if findings:
        w("| Stage | Severity | Weight | Finding | ATT&CK |\n|---|---|---|---|---|")
        for f in findings:
            weight = f"+{f['weight']}" if isinstance(f.get("weight"), int) else "—"
            w(f"| {f['stage']} | {_cell(f.get('severity'))} | {weight} | "
              f"{_cell(f['title'])} | {_cell(', '.join(f.get('attack') or []))} |")
        w("")
    else:
        w("No stage raised a finding.\n")

    dec = report.get("decision")
    if dec:
        w("## Decision\n")
        w(f"**{_cell(str(dec.get('verdict', '')).upper())}** at stage "
          f"`{_cell(dec.get('stage'))}`, by `{_cell(dec.get('source'))}`: "
          f"{_cell(dec.get('reason'))}\n")

    sb = report.get("sandbox")
    if sb:
        w("## What it typed (keystroke cage)\n")
        contained = sb.get("contained", True)
        w("| | |\n|---|---|")
        w(f"| Keystrokes | {_cell(sb.get('keystrokes'))} |")
        w(f"| Speed | {_cell(sb.get('wpm'))} wpm |")
        w(f"| Timing variation (CV) | {_cell(sb.get('interval_cv'))} |")
        w(f"| Contained | {'yes — nothing reached the desktop' if contained else '**NO**'} |")
        w(f"| Stopped early | {'yes' if sb.get('aborted_early') else 'no'} |")
        w(f"| Cage verdict | {_cell(str(sb.get('verdict', '')).upper())} "
          f"{_cell(sb.get('score'))}/100 |")
        if sb.get("target"):
            w(f"| Target OS | {_cell(sb['target'])} |")
        w("")
        if sb.get("transcript"):
            w("Recorded payload (as typed — **never executed**):\n")
            w(_fence(sb["transcript"]) + "\n")
        if sb.get("decoded"):
            w("Decoded / de-obfuscated:\n")
            w(_fence(sb["decoded"]) + "\n")
        if sb.get("iocs"):
            w("Indicators of compromise:\n")
            for ioc in sb["iocs"]:
                w(f"- `{_cell(ioc)}`")
            w("")

    st = report.get("storage")
    if st:
        w("## Storage scan\n")
        w("| | |\n|---|---|")
        w(f"| Mounted read-only | {'yes' if st.get('mounted') else 'no'} |")
        w(f"| Partitions | {_cell(st.get('partitions'))} |")
        w(f"| Files scanned | {_cell(st.get('files'))} |")
        w(f"| Verdict | {_cell(str(st.get('verdict', '')).upper())} "
          f"{_cell(st.get('score'))}/100 |")
        if st.get("error"):
            w(f"| Error | {_cell(st['error'])} |")
        w("")
        if st.get("iocs"):
            w("Indicators of compromise:\n")
            for ioc in st["iocs"]:
                w(f"- `{_cell(ioc)}`")
            w("")

    w("## Timeline\n")
    start = inc["start"]
    w("| Time | +s | Event | What happened |\n|---|---|---|---|")
    for rec in report["records"]:
        w(f"| {time.strftime('%H:%M:%S', time.localtime(rec['ts']))} | "
          f"{rec['ts'] - start:.2f} | `{rec['event']}` | {_cell(describe(rec))} |")
    w("")

    ctx = report.get("context") or []
    if ctx:
        w("Daemon state before the device arrived:\n")
        for rec in ctx:
            w(f"- {_ts(rec['ts'])} `{rec['event']}` — {_cell(describe(rec))}")
        w("")

    ev, cap = report["evidence"], report["capture"]
    w("## Evidence\n")
    w("| | |\n|---|---|")
    w(f"| Audit log | `{_cell(ev['log'])}` |")
    w(f"| Audit log SHA-256 (at report time) | `{_cell(ev['log_sha256'])}` |")
    w(f"| Records in this incident | {ev['records']} |")
    w(f"| Records SHA-256 | `{ev['records_sha256']}` |")
    if cap["path"]:
        w(f"| Keystroke capture | `{_cell(cap['path'])}` |")
        w(f"| Capture SHA-256 | `{_cell(cap['sha256'])}` |")
        w(f"| Capture keystrokes | {_cell(cap['keystrokes'])} over "
          f"{_cell(cap['duration'])} s |")
    w("")
    w(f"The records hash is {ev['hash_method']}. Check this report against "
      f"the original log with `usbsanity report --verify <this file>`.\n")
    w("<details><summary>Raw audit records</summary>\n")
    w(_fence("\n".join(canonical(r) for r in report["records"]), "json"))
    w("\n</details>\n")
    return "\n".join(out)


RENDERERS = {"md": render_markdown, "markdown": render_markdown, "json": render_json}


# -- verification -------------------------------------------------------------
_MD_DIGEST = re.compile(r"Records SHA-256 \| `([0-9a-f]{64})`")
_MD_RAW = re.compile(r"<summary>Raw audit records</summary>\s*(`{3,})json\n(.*?)\n\1",
                     re.S)


def read_report(text: str) -> tuple[str, list[dict[str, Any]]]:
    """(claimed records digest, embedded records) from a JSON or Markdown report."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        try:
            return data["evidence"]["records_sha256"], list(data["records"])
        except (KeyError, TypeError):
            raise ValueError("JSON is not a usbsanity report") from None
    m = _MD_DIGEST.search(text)
    raw = _MD_RAW.search(text)
    if not m or not raw:
        raise ValueError("no evidence section found -- not a usbsanity report?")
    records = [json.loads(line) for line in raw.group(2).splitlines() if line.strip()]
    return m.group(1), records


@dataclass(slots=True)
class Verification:
    claimed: str
    embedded_ok: bool            # the report's own records still hash to its claim
    matched: Incident | None     # the incident in the log with that same hash

    @property
    def ok(self) -> bool:
        return self.embedded_ok and self.matched is not None


def verify_report(text: str, incidents: list[Incident]) -> Verification:
    """Check a report against the log it claims to come from.

    Two independent checks: the records printed in the report must hash to
    the digest it states (else the report was edited), and some incident in
    the log must hash to that same digest (else the log no longer contains
    what the report describes -- or the report never came from it).
    """
    claimed, records = read_report(text)
    embedded_ok = records_digest(records) == claimed
    matched = next((i for i in incidents if records_digest(i.records) == claimed), None)
    return Verification(claimed=claimed, embedded_ok=embedded_ok, matched=matched)
