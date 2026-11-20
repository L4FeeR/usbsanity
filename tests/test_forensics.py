"""Tests for M9 (forensics).

Everything here runs on JSON written to a temp dir: the timeline and the
report are pure functions of the audit log, which is the point -- a log
copied off the machine that was attacked must report the same way anywhere.
"""

import json
import os
import tempfile
import time
from pathlib import Path

import pytest

from usbsanity import cli
from usbsanity.core import log as logmod
from usbsanity.forensics import (build_incidents, build_report, describe,
                                 filter_events, find_capture, load_events,
                                 parse_when, records_digest, render_json,
                                 render_markdown, select_incident, verify_report)
from usbsanity.forensics.samples import write_sample_log


def tmpdir() -> Path:
    return Path(tempfile.mkdtemp(prefix="usbsanity-forensics-"))


def rec(ts, event, uid=None, **fields):
    r = {"ts": ts, "event": event, **fields}
    if uid is not None:
        r["uid"] = uid
    return r


def write_log(records, raw_lines=()) -> Path:
    path = tmpdir() / "events.jsonl"
    with path.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
        for line in raw_lines:
            fh.write(line + "\n")
    return path


@pytest.fixture(scope="module")
def sample():
    logmod.setup("WARNING")
    path = write_sample_log(tmpdir(), start=1_790_000_000.0)
    loaded = load_events(path)
    incidents, system = build_incidents(loaded.records)
    return path, incidents, system


class TestLoading:
    def test_skips_torn_and_foreign_lines(self):
        path = write_log([rec(1, "daemon.started")],
                         raw_lines=['{"ts": 2, "event": "device.det', "[1,2]",
                                    '{"event": "no.ts"}', ""])
        loaded = load_events(path)
        assert len(loaded.records) == 1
        assert loaded.skipped == 3

    def test_sorted_by_time_stable(self):
        path = write_log([rec(5, "b"), rec(1, "a"), rec(5, "c")])
        assert [r["event"] for r in load_events(path).records] == ["a", "b", "c"]


class TestWhen:
    def test_relative(self):
        assert parse_when("2h", now=10_000) == 10_000 - 7200
        assert parse_when("30m", now=10_000) == 10_000 - 1800
        assert parse_when("1.5d", now=200_000) == 200_000 - 129_600

    def test_iso(self):
        assert parse_when("2026-11-20T10:00") == \
            time.mktime((2026, 11, 20, 10, 0, 0, 0, 0, -1))

    def test_garbage(self):
        with pytest.raises(ValueError):
            parse_when("yesterday-ish")

    def test_filter(self):
        rs = [rec(1, "a", "x"), rec(5, "b", "y"), rec(9, "c", "x")]
        assert [r["event"] for r in filter_events(rs, since=2, until=9)] == ["b", "c"]
        assert [r["event"] for r in filter_events(rs, uid="x")] == ["a", "c"]


class TestIncidents:
    def test_replug_is_a_new_incident(self):
        rs = [rec(1, "device.detected", "d"), rec(2, "device.removed", "d"),
              rec(3, "device.detected", "d"), rec(4, "device.analyzed", "d")]
        incidents, _ = build_incidents(rs)
        assert [len(i.records) for i in incidents] == [2, 2]
        assert [i.number for i in incidents] == [1, 2]

    def test_lost_removal_still_splits(self):
        # A missed remove uevent must not merge two plug-ins into one story.
        rs = [rec(1, "device.detected", "d"), rec(3, "device.detected", "d")]
        assert len(build_incidents(rs)[0]) == 2

    def test_interleaved_devices_stay_apart(self):
        rs = [rec(1, "device.detected", "a"), rec(2, "device.detected", "b"),
              rec(3, "device.blocked", "a"), rec(4, "device.authorized", "b")]
        incidents, _ = build_incidents(rs)
        assert {i.uid: i.outcome for i in incidents} == {"a": "blocked",
                                                          "b": "authorized"}

    def test_system_records_kept_apart(self):
        incidents, system = build_incidents([rec(1, "daemon.started"),
                                             rec(2, "device.detected", "a")])
        assert [r["event"] for r in system] == ["daemon.started"]
        assert len(incidents) == 1

    def test_outcome_last_action_wins(self):
        # Caged (authorized so it can type), then blocked: blocked.
        rs = [rec(1, "device.detected", "a"), rec(2, "device.authorized", "a"),
              rec(3, "device.blocked", "a")]
        assert build_incidents(rs)[0][0].outcome == "blocked"

    def test_outcome_held_and_observed(self):
        held = build_incidents([rec(1, "device.detected", "a", authorized=False)])
        seen = build_incidents([rec(1, "device.detected", "a", authorized=True)])
        assert held[0][0].outcome == "held"
        assert seen[0][0].outcome == "observed"

    def test_worst_verdict_and_score(self):
        rs = [rec(1, "device.analyzed", "a", score=40, verdict="inspect"),
              rec(2, "sandbox.report", "a", score=95, verdict="block")]
        inc = build_incidents(rs)[0][0]
        assert (inc.verdict, inc.score) == ("block", 95)

    def test_findings_old_and_new_records(self):
        # Records from before finding_detail existed carry ids only.
        rs = [rec(1, "device.analyzed", "a", findings=["desc.no_serial"]),
              rec(2, "sandbox.report", "a", findings=["hid.injection_rate"],
                  finding_detail=[{"id": "hid.injection_rate", "title": "Typed fast",
                                   "severity": "critical", "weight": 40,
                                   "attack": ["T1200"]}])]
        inc = build_incidents(rs)[0][0]
        assert [f["title"] for f in inc.findings] == ["desc.no_serial", "Typed fast"]
        assert inc.attack == ["T1200"]

    def test_select(self, sample):
        _, incidents, _ = sample
        assert select_incident(incidents, None) is incidents[-1]
        assert select_incident(incidents, "2") is incidents[1]
        assert select_incident(incidents, "99") is None
        assert select_incident(incidents, "leonardo").label == "Arduino Leonardo"
        assert select_incident([], None) is None


class TestSample:
    def test_three_stories(self, sample):
        _, incidents, system = sample
        assert [(i.verdict, i.outcome) for i in incidents] == [
            ("allow", "authorized"), ("block", "blocked"), ("block", "blocked")]
        assert {r["event"] for r in system} >= {"daemon.started", "gate.engaged"}

    def test_ducky_caught_by_cage(self, sample):
        _, incidents, _ = sample
        ducky = incidents[1]
        assert ducky.assessment["verdict"] == "inspect"   # M3 alone lets it through
        assert ducky.sandbox["verdict"] == "block"        # M4 catches it
        assert "T1200" in ducky.attack

    def test_every_record_describes(self, sample):
        path, _, _ = sample
        for r in load_events(path).records:
            assert describe(r)


class TestReport:
    def test_markdown_has_the_story(self, sample):
        path, incidents, system = sample
        md = render_markdown(build_report(incidents[1], system, path,
                                          path.parent / "captures"))
        for needle in ("# USBSanity incident report", "**Blocked**", "## Timeline",
                       "never executed", "Capture SHA-256", "T1200",
                       "Raw audit records"):
            assert needle in md

    def test_capture_found_and_hashed(self, sample):
        path, incidents, system = sample
        rep = build_report(incidents[1], system, path, path.parent / "captures")
        assert rep["capture"]["path"] and len(rep["capture"]["sha256"]) == 64
        assert rep["capture"]["keystrokes"] > 0

    def test_capture_fallback_by_uid(self, sample):
        # Logs from before `sandbox.capture` existed: match by uid and time.
        path, incidents, _ = sample
        ducky = incidents[1]
        capture = Path(ducky.capture_path)
        os.utime(capture, (ducky.end, ducky.end))   # as if written at the time
        stripped = build_incidents([r for r in ducky.records
                                    if r["event"] != "sandbox.capture"])[0][0]
        assert stripped.capture_path is None
        assert find_capture(stripped, path.parent / "captures") == capture
        # A capture of some other device in the same window is not it.
        other = build_incidents([dict(r, uid="someone-else") for r in stripped.records])
        assert find_capture(other[0][0], path.parent / "captures") is None

    def test_hostile_strings_cannot_break_markdown(self):
        payload = "```\n| evil | row |\n</details>"
        rs = [rec(1, "device.detected", "a", label="Ev|l`Dev\nice", devpath="1-1"),
              rec(2, "sandbox.report", "a", transcript=payload, verdict="block",
                  score=99, keystrokes=3)]
        incidents, _ = build_incidents(rs)
        md = render_markdown(build_report(incidents[0]))
        assert "Ev\\|l'Dev ice" in md                   # cell neutralised
        assert "````\n" + payload + "\n````" in md       # longer fence than payload
        assert verify_report(md, incidents).ok           # and still verifiable

    def test_verify_roundtrip_both_formats(self, sample):
        path, incidents, system = sample
        rep = build_report(incidents[2], system, path)
        for text in (render_markdown(rep), render_json(rep)):
            v = verify_report(text, incidents)
            assert v.ok and v.matched is incidents[2]

    def test_verify_catches_edited_report(self, sample):
        path, incidents, system = sample
        text = render_json(build_report(incidents[2], system, path))
        data = json.loads(text)
        data["records"][0]["label"] = "Totally Innocent Keyboard"
        v = verify_report(json.dumps(data), incidents)
        assert not v.embedded_ok and not v.ok

    def test_verify_catches_edited_log(self, sample):
        path, incidents, system = sample
        text = render_markdown(build_report(incidents[2], system, path))
        doctored = [dict(r) for r in incidents[2].records[:-1]]  # drop the removal
        assert not verify_report(text, build_incidents(doctored)[0]).ok

    def test_digest_is_order_and_content_sensitive(self):
        a, b = rec(1, "x", "u"), rec(2, "y", "u")
        assert records_digest([a, b]) != records_digest([b, a])
        assert records_digest([a]) == records_digest([dict(reversed(list(a.items())))])

    def test_verify_rejects_non_reports(self):
        with pytest.raises(ValueError):
            verify_report("# just some notes", [])
        with pytest.raises(ValueError):
            verify_report('{"hello": 1}', [])


class TestAuditTrail:
    def test_audit_log_path_unwritable(self):
        d = tmpdir()
        (d / "events.jsonl").write_text("")
        os.chmod(d / "events.jsonl", 0o444)
        try:
            if os.geteuid() != 0:                      # root ignores modes
                assert logmod.audit_log_path(d) is None
        finally:
            os.chmod(d / "events.jsonl", 0o644)

    def test_setup_audited_writes(self):
        d = tmpdir()
        try:
            assert logmod.setup_audited("WARNING", d) == d / "events.jsonl"
            logmod.audit("test.event", uid="u", n=1)
            line = json.loads((d / "events.jsonl").read_text().splitlines()[-1])
            assert line["event"] == "test.event" and line["n"] == 1
        finally:
            logmod.setup("WARNING")                    # detach the sink again

    def test_finding_records(self):
        from usbsanity.analyzer import analyze
        from usbsanity.analyzer.samples import badusb_flash_drive
        recs = logmod.finding_records(analyze(badusb_flash_drive()).findings)
        assert recs and set(recs[0]) == {"id", "title", "severity", "weight", "attack"}
        json.dumps(recs)


class TestCli:
    def run(self, capsys, *argv):
        code = cli.main(list(argv))
        return code, capsys.readouterr()

    def test_incidents_and_timeline(self, sample, capsys):
        path, _, _ = sample
        code, out = self.run(capsys, "incidents", "--log", str(path))
        assert code == 0 and "Arduino Leonardo" in out.out
        code, out = self.run(capsys, "incidents", "--log", str(path), "--notable")
        assert "SanDisk 3.2Gen1" not in out.out
        code, out = self.run(capsys, "timeline", "--log", str(path), "--incident", "2")
        assert code == 0 and "sandbox.report" in out.out
        assert "daemon.started" not in out.out

    def test_report_file_and_verify(self, sample, capsys):
        path, _, _ = sample
        out_file = tmpdir() / "r.md"
        code, _ = self.run(capsys, "report", "2", "--log", str(path), "-o", str(out_file))
        assert code == 0 and out_file.read_text().startswith("# USBSanity")
        code, _ = self.run(capsys, "report", "--log", str(path), "--verify", str(out_file))
        assert code == 0
        out_file.write_text(out_file.read_text().replace('"ms":4.12', '"ms":40.12'))
        code, _ = self.run(capsys, "report", "--log", str(path), "--verify", str(out_file))
        assert code == 2

    def test_missing_log(self, capsys):
        code, out = self.run(capsys, "incidents", "--log", "/nonexistent/x.jsonl")
        assert code == 1 and "no audit log" in out.err

    def test_bad_since(self, sample, capsys):
        path, _, _ = sample
        code, out = self.run(capsys, "timeline", "--log", str(path), "--since", "soon")
        assert code == 1 and "not a time" in out.err
