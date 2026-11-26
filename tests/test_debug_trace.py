"""Tests for the debug tools (zpa-siem-ctl rawlog/explain/...) and the
dashboard log trace. Synthetic, anonymised log lines only.
"""

import gzip
import json
import os
from datetime import date, datetime
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

import debug_tools
import log_trace
from session_parser import build_sessions, day_window_utc

TZ = ZoneInfo("Europe/Rome")
USER = "m.rossi@example.com"


def zline(prefix, sid, status, auth, unauth="", user=USER, pub="203.0.113.10",
          priv="10.0.0.5", trusted=("Trusted Network",), client="zpn_client_type_zapp",
          version="4.7.0.1", rx=100, tx=50):
    """One syslog line in the production shape (no LogTimestamp)."""
    rec = {
        "Username": user, "SessionID": sid, "SessionStatus": f"ZPN_STATUS_{status}",
        "Version": version, "PrivateIP": priv, "PublicIP": pub, "CountryCode": "IT",
        "TimestampAuthentication": auth, "TimestampUnAuthentication": unauth,
        "TotalBytesRx": rx, "TotalBytesTx": tx, "Hostname": "LT-0042",
        "Platform": "windows", "ClientType": client,
        "TrustedNetworksNames": list(trusted), "City": "Milano",
    }
    return f"{prefix} 192.0.2.1  {json.dumps(rec)}\n"


def write_gz(path, lines):
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.writelines(lines)


@pytest.fixture
def logdir(tmp_path):
    """Day 2026-10-16 (CEST, UTC+2): file 20261017 holds the bulk of the day."""
    lines = [
        # Track 1: sidA then sidB (same private IP, 10s gap) -> merged
        zline("Oct 16 08:25:21", "sidA", "AUTHENTICATED", "2026-10-16T06:25:21.000Z"),
        zline("Oct 16 08:30:21", "sidA", "AUTHENTICATED", "2026-10-16T06:25:21.000Z"),
        zline("Oct 16 08:30:21", "sidA", "AUTHENTICATED", "2026-10-16T06:25:21.000Z"),  # replay
        zline("Oct 16 12:00:03", "sidA", "DISCONNECTED", "2026-10-16T06:25:21.000Z",
              "2026-10-16T10:00:03.000Z"),
        zline("Oct 16 12:00:13", "sidB", "AUTHENTICATED", "2026-10-16T10:00:13.000Z",
              pub="198.51.100.7"),
        zline("Oct 16 18:48:10", "sidB", "DISCONNECTED", "2026-10-16T10:00:13.000Z",
              "2026-10-16T16:48:10.000Z", pub="198.51.100.7"),
        # Auth probe < 5s -> excluded
        zline("Oct 16 09:00:00", "sidP", "DISCONNECTED", "2026-10-16T07:00:00.000Z",
              "2026-10-16T07:00:01.000Z"),
        # Machine tunnel -> excluded by ClientType
        zline("Oct 16 09:10:00", "sidM", "AUTHENTICATED", "2026-10-16T07:10:00.000Z",
              client="zpn_client_type_machine_tunnel"),
        # Track 2: different trusted network, starts while track 1 is open
        zline("Oct 16 13:46:40", "sidC", "AUTHENTICATED", "2026-10-16T11:46:40.000Z",
              pub="203.0.113.99", priv="192.168.0.3", trusted=()),
        zline("Oct 16 17:52:42", "sidC", "DISCONNECTED", "2026-10-16T11:46:40.000Z",
              "2026-10-16T15:52:42.000Z", pub="203.0.113.99", priv="192.168.0.3", trusted=()),
        # Someone else: must never show up
        zline("Oct 16 10:00:00", "sidX", "AUTHENTICATED", "2026-10-16T08:00:00.000Z",
              user="other@example.com"),
    ]
    write_gz(tmp_path / "zpa.log-20261017.gz", lines)
    write_gz(tmp_path / "zpa.log-20261016.gz", [
        # Session of the previous day still logging after midnight
        zline("Oct 16 00:10:00", "sidY", "AUTHENTICATED", "2026-10-15T21:00:00.000Z"),
    ])
    return tmp_path


@pytest.fixture
def config(logdir, tmp_path_factory):
    out = tmp_path_factory.mktemp("reports")
    return SimpleNamespace(
        timezone=TZ, timezone_name="Europe/Rome", log_dir=str(logdir),
        output_dir=str(out), max_client_version=10, trim_stale_end=False, syslog_port=514,
        syslog_protocol="tcp",
    )


# --- session_parser additions ---

def test_day_window_utc_handles_dst_change():
    start, end = day_window_utc("2026-10-25", TZ)  # CEST -> CET, 25h day
    assert (end - start).total_seconds() == 25 * 3600
    start, end = day_window_utc("2026-03-29", TZ)  # CET -> CEST, 23h day
    assert (end - start).total_seconds() == 23 * 3600
    start, end = day_window_utc("2026-10-16", TZ)
    assert start.isoformat() == "2026-10-15T22:00:00+00:00"


def test_merge_decisions_explain_each_session(logdir):
    recs = [debug_tools.parse_payload(l)
            for l in debug_tools.iter_lines(str(logdir / "zpa.log-20261017.gz"))]
    decisions = []
    rows = build_sessions((r for r in recs if r["Username"] == USER), TZ,
                          max_client_version=10, decisions=decisions)
    assert len(rows) == 2
    by_sid = {d["sid"]: d for d in decisions}
    assert by_sid["sidA"]["rule"] == "first"
    assert by_sid["sidB"]["action"] == "merged"
    assert by_sid["sidB"]["rule"] == "same_private_ip"
    assert by_sid["sidB"]["gap_s"] == 10
    assert by_sid["sidC"]["action"] == "new_track"
    assert by_sid["sidC"]["rule"] == "trusted_network_changed"


def test_decisions_do_not_change_rows(logdir):
    recs = [debug_tools.parse_payload(l)
            for l in debug_tools.iter_lines(str(logdir / "zpa.log-20261017.gz"))]
    plain = build_sessions(list(recs), TZ, max_client_version=10)
    traced = build_sessions(list(recs), TZ, max_client_version=10, decisions=[])
    assert plain == traced


# --- debug_tools ---

def test_syslog_prefix_year_and_timezone():
    dt = debug_tools.parse_syslog_prefix("Oct 16 08:25:21 host x", TZ, date(2026, 10, 17))
    assert dt == datetime(2026, 10, 16, 8, 25, 21, tzinfo=TZ)
    # New Year: a December line in a January file belongs to the previous year
    dt = debug_tools.parse_syslog_prefix("Dec 31 23:59:00 host x", TZ, date(2027, 1, 1))
    assert dt.year == 2026
    assert debug_tools.parse_syslog_prefix("garbage", TZ, date(2026, 1, 1)) is None


def test_files_for_range_picks_day_files(logdir):
    files = debug_tools.files_for_range(str(logdir), date(2026, 10, 16), date(2026, 10, 16),
                                        today=date(2026, 11, 10))
    names = [os.path.basename(p) for p in files]
    assert names == ["zpa.log-20261016.gz", "zpa.log-20261017.gz"]


def test_collect_sessions_filters_user_and_verdicts(logdir):
    files = debug_tools.files_for_range(str(logdir), date(2026, 10, 16), date(2026, 10, 16),
                                        today=date(2026, 11, 10))
    sessions = debug_tools.collect_sessions(files, "M.ROSSI@example.com", tz=TZ)
    assert "sidX" not in sessions
    assert sessions["sidP"].report_verdict(10).startswith("excluded: auth probe")
    assert sessions["sidM"].report_verdict(10).startswith("excluded: ClientType")
    assert sessions["sidA"].report_verdict(10) == "kept"
    assert len(sessions["sidA"].records) == 4
    assert sessions["sidA"].records[0]["log_ts"] == datetime(2026, 10, 16, 8, 25, 21, tzinfo=TZ)


def test_rawlog_cli_window_and_out(config, tmp_path, capsys):
    out = tmp_path / "raw.log"
    args = SimpleNamespace(log_dir=None, user=USER, session_id=None, date=None,
                           time_from="2026-10-16 13:00", time_to="2026-10-16 14:00",
                           all_clients=False, records=False, raw=False,
                           out=str(out), preserve=None)
    assert debug_tools.cmd_rawlog(args, config) == 0
    text = capsys.readouterr().out
    # sidB (12:00-18:48) and sidC (13:46-17:52) overlap; sidA ended at 12:00
    assert "sidB" in text and "sidC" in text and "sidA" not in text
    assert "sha256" in text
    # sidY (previous day, still open) overlaps too: 2 + 2 + 1 lines
    assert len(out.read_text().splitlines()) == 5


def test_logfiles_expiry(config, capsys):
    args = SimpleNamespace(log_dir=None, warn_days=5)
    assert debug_tools.cmd_logfiles(args, config) == 0
    assert "zpa.log-20261017.gz" in capsys.readouterr().out


def test_stats_gaps(config, capsys):
    st = debug_tools.compute_day_stats(
        [os.path.join(config.log_dir, "zpa.log-20261017.gz")], "2026-10-16", TZ)
    assert st["in_day"] == 11
    assert st["hourly"][8] == 3
    gaps = debug_tools.gap_hours(st["hourly"], "2026-10-16", TZ,
                                 now=datetime(2026, 11, 1, tzinfo=TZ))
    assert 3 in gaps and 8 not in gaps


# --- log_trace ---

def _trace(config, monkeypatch):
    monkeypatch.setattr(log_trace, "find_log_sources", lambda d, day: (
        [os.path.join(d, "zpa.log-20261016.gz"), os.path.join(d, "zpa.log-20261017.gz")], day))
    return log_trace.build_trace(config, "2026-10-16", USER)


def test_trace_assigns_every_record(config, monkeypatch):
    t = _trace(config, monkeypatch)
    assert [tr["session_ids"] for tr in t["tracks"]] == [["sidA", "sidB"], ["sidC"]]
    assign = {r["sid"]: r["assignment"] for r in t["records"]}
    assert assign["sidA"] == "track 1" and assign["sidB"] == "track 1"
    assert assign["sidC"] == "track 2"
    assert assign["sidP"].startswith("excluded: auth probe")
    assert assign["sidM"].startswith("excluded: ClientType")
    assert assign["sidY"] == "other day: 2026-10-15"
    assert "sidX" not in assign
    # Same payload as an earlier record of the SID (periodic / replayed)
    assert sum(r["duplicate"] for r in t["records"]) == 2
    assert t["time_source"] == "syslog receive time"
    # Records are in time order and carry the original line
    times = [r["time"] for r in t["records"]]
    assert times[0] == "00:10:00" and t["records"][0]["raw"].startswith("Oct 16 00:10:00")


def test_trace_reconciles_with_report_on_disk(config, monkeypatch):
    # The nightly report saw sidA still open: one row "In corso" with sidA only.
    report = {"generated_at": "2026-10-17T00:05:12", "sessions": [
        {"username": USER, "session_start": "08:25:21", "session_end": "In corso",
         "duration": "In corso", "session_ids": ["sidA"]},
        {"username": USER, "session_start": "13:46:40", "session_end": "17:52:42",
         "duration": "04:06:02", "main_public_ip": "",  # TEST-NET is not public-class
         "main_private_ip": "192.168.0.3", "city": "Milano", "trusted_network": "",
         "session_ids": ["sidC"]},
        {"username": USER, "session_start": "20:00:00", "session_end": "21:00:00",
         "duration": "01:00:00", "session_ids": ["sidZ"]},
    ]}
    with open(os.path.join(config.output_dir, "zpa-report-2026-10-16.json"), "w") as f:
        json.dump(report, f)
    t = _trace(config, monkeypatch)
    t1, t2 = t["tracks"]
    assert t1["report_match"] == "changed"
    assert "end" in t1["report_diff"] and "session_ids" in t1["report_diff"]
    assert t2["report_match"] == "exact", t2["report_diff"]
    assert [r["session_ids"] for r in t["report_only_rows"]] == [["sidZ"]]
    assert t["report"]["generated_at"] == "2026-10-17T00:05:12"
    assert t1["report_row"]["session_end"] == "In corso"
    # Every record of the day arrived before the 00:05 run on the 17th
    assert not any(r["late"] for r in t["records"])


def test_trace_unavailable_for_unknown_user(config):
    with pytest.raises(log_trace.TraceUnavailable):
        log_trace.build_trace(config, "2026-10-16", "nobody@example.com")


def test_trace_unavailable_when_logs_expired(config, monkeypatch):
    monkeypatch.setattr(log_trace, "find_log_sources", lambda d, day: ([], day))
    with pytest.raises(log_trace.TraceUnavailable):
        log_trace.build_trace(config, "2026-01-01", USER)
    # With a report on disk the drawer still shows what the report says
    with open(os.path.join(config.output_dir, "zpa-report-2026-01-01.json"), "w") as f:
        json.dump({"generated_at": "2026-01-02T00:05:00", "sessions": [
            {"username": USER, "session_start": "08:00:00", "session_end": "09:00:00"}]}, f)
    t = log_trace.build_trace(config, "2026-01-01", USER)
    assert t["raw_available"] is False
    assert t["records"] == [] and len(t["report_only_rows"]) == 1


def test_trace_busy_when_scan_running(config, monkeypatch):
    monkeypatch.setattr(log_trace, "find_log_sources", lambda d, day: ([], day))
    log_trace._SCAN_LOCK.acquire()
    try:
        with pytest.raises(log_trace.TraceBusy):
            log_trace.get_trace(config, "2026-10-16", "nobody@example.com")
    finally:
        log_trace._SCAN_LOCK.release()


def test_explain_cli_shows_merge_reasons(config, monkeypatch, capsys):
    monkeypatch.setattr(log_trace, "find_log_sources", lambda d, day: (
        [os.path.join(d, "zpa.log-20261017.gz")], day))
    args = SimpleNamespace(log_dir=None, output_dir=None, user=USER,
                           date="2026-10-16", json=False)
    assert debug_tools.cmd_explain(args, config) == 0
    out = capsys.readouterr().out
    assert "same Private IP 10.0.0.5" in out
    assert "trusted_network_changed" in out
    assert "auth probe" in out


def test_trace_splits_a_reauthenticated_session_by_day(config, monkeypatch):
    """ZPA re-authenticates a long tunnel inside the same SessionID: each
    record belongs to the day of its own TimestampAuthentication, as in the
    report, whatever the file order."""
    d = config.log_dir
    write_gz(os.path.join(d, "zpa.log-20261018.gz"), [
        zline("Oct 17 09:00:00", "sidR", "AUTHENTICATED", "2026-10-17T07:00:00.000Z", rx=900),
    ])
    write_gz(os.path.join(d, "zpa.log-20261017.gz"), gzip.open(
        os.path.join(d, "zpa.log-20261017.gz"), "rt").readlines() + [
        zline("Oct 16 21:00:00", "sidR", "AUTHENTICATED", "2026-10-16T19:00:00.000Z", rx=500),
        zline("Oct 16 23:30:00", "sidR", "AUTHENTICATED", "2026-10-16T19:00:00.000Z", rx=600),
        zline("Oct 17 01:10:00", "sidR", "AUTHENTICATED", "2026-10-16T19:00:00.000Z", rx=700),
    ])
    write_gz(os.path.join(d, "zpa.log-20261016.gz"), [
        zline("Oct 16 00:10:00", "sidY", "AUTHENTICATED", "2026-10-15T21:00:00.000Z"),
        zline("Oct 16 00:20:00", "sidR", "AUTHENTICATED", "2026-10-15T20:00:00.000Z", rx=100),
    ])
    monkeypatch.setattr(log_trace, "find_log_sources", lambda d_, day: ([
        os.path.join(d, f) for f in
        ("zpa.log-20261018.gz", "zpa.log-20261017.gz", "zpa.log-20261016.gz")], day))
    t = log_trace.build_trace(config, "2026-10-16", USER)
    (track,) = [x for x in t["tracks"] if "sidR" in x["session_ids"]]
    assert track["start"] == "21:00:00" and track["end"] == "In corso"
    assert track["last_activity"] == "2026-10-17 01:10:00"
    assign = [(r["time"], r["assignment"]) for r in t["records"] if r["sid"] == "sidR"]
    assert assign == [
        ("00:20:00", "other day: 2026-10-15 (auth 22:00:00)"),
        ("21:00:00", f"track {track['index']}"),
        ("23:30:00", f"track {track['index']}"),
        ("01:10:00", f"track {track['index']}"),
        ("09:00:00", "other day: 2026-10-17 (auth 09:00:00)"),
    ]
    (sess,) = [s for s in t["sessions"] if s["sid"] == "sidR"]
    assert sess["start"] == "21:00:00" and sess["records"] == 3
