"""Tests for the log trace endpoint and drawer in the dashboard."""

import pytest

import log_trace
import web_dashboard


@pytest.fixture
def client():
    app = web_dashboard.create_app()
    app.config["TESTING"] = True
    c = app.test_client()
    with c.session_transaction(base_url="https://localhost") as s:
        s["authenticated"] = True
    return c


def _get(client, url):
    return client.get(url, base_url="https://localhost")


def test_trace_requires_login():
    app = web_dashboard.create_app()
    app.config["TESTING"] = True
    r = app.test_client().get("/report/2026-10-16/trace?user=a@example.com",
                              base_url="https://localhost")
    assert r.status_code == 302


@pytest.mark.parametrize("url", [
    "/report/2026-10-16/trace",                       # no user
    "/report/..%2F..%2Fetc/trace?user=a@example.com",  # not a date
    "/report/2026-13-45/trace?user=a@example.com",    # impossible date
    "/report/2026-10-16/trace?user=a%0aevent=forged",  # log injection
])
def test_trace_rejects_bad_input(client, url):
    r = _get(client, url)
    assert r.status_code in (400, 404)
    if r.status_code == 400:
        assert r.get_json()["error"] == "bad_request"


def test_trace_disabled_by_config(client, monkeypatch):
    cfg = client.application.config["ZPA_CONFIG"]
    monkeypatch.setattr(type(cfg), "dashboard_enable_log_trace", property(lambda self: False))
    r = _get(client, "/report/2026-10-16/trace?user=a@example.com")
    assert r.status_code == 403


def test_trace_maps_errors(client, monkeypatch):
    def unavailable(*a, **k):
        raise log_trace.TraceUnavailable("gone")
    monkeypatch.setattr(log_trace, "get_trace", unavailable)
    r = _get(client, "/report/2026-10-16/trace?user=a@example.com")
    assert r.status_code == 404 and r.get_json()["error"] == "raw_unavailable"

    def busy(*a, **k):
        raise log_trace.TraceBusy("busy")
    monkeypatch.setattr(log_trace, "get_trace", busy)
    r = _get(client, "/report/2026-10-16/trace?user=a@example.com")
    assert r.status_code == 503 and r.headers["Retry-After"] == "5"

    def boom(*a, **k):
        raise OSError("/var/log/zpa/zpa.log-20261017.gz: secret path detail")
    monkeypatch.setattr(log_trace, "get_trace", boom)
    r = _get(client, "/report/2026-10-16/trace?user=a@example.com")
    body = r.get_json()
    assert r.status_code == 500 and body["request_id"]
    assert "secret" not in body["message"]  # details only in app.log


def test_trace_returns_json(client, monkeypatch):
    monkeypatch.setattr(log_trace, "get_trace", lambda c, d, u: {
        "date": d, "user": u, "records": [], "scan_ms": 1, "cached": False})
    r = _get(client, "/report/2026-10-16/trace?user=a@example.com")
    assert r.status_code == 200
    assert r.get_json()["user"] == "a@example.com"


def test_csp_forbids_inline_scripts(client):
    r = _get(client, "/login")
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]


def test_trace_xlsx_export_blocks_formulas(client, monkeypatch, tmp_path):
    import io
    from openpyxl import load_workbook

    trace = {
        "date": "2026-10-16", "user": "a@example.com", "timezone": "Europe/Rome",
        "time_source": "syslog receive time", "sources": [{"file": "zpa.log-20261017.gz"}],
        "report": None, "scanned_at": "x", "truncated": False, "scan_ms": 1, "cached": False,
        "tracks": [{"index": 1, "start": "08:00:00", "end": "09:00:00", "duration": "01:00:00",
                    "main_public_ip": "", "other_public_ips": [], "main_private_ip": "",
                    "other_private_ips": [], "city": "", "device": "=HYPERLINK(\"x\")",
                    "trusted_network": "", "session_ids": ["s1"], "report_match": "exact"}],
        "sessions": [{"sid": "s1", "track": 1, "verdict": "kept", "start_day": "2026-10-16",
                      "start": "08:00:00", "end": "09:00:00", "duration_s": 3600, "records": 1,
                      "client_type": "zapp", "version": "4", "public_ips": [], "private_ips": [],
                      "cities": [], "trusted_network": "", "hostname": "=1+1"}],
        "merge_decisions": [{"sid": "s1", "track": 1, "action": "new_track", "rule": "first",
                             "gap_s": None, "detail": "first"}],
        "records": [{"n": 1, "day": "2026-10-16", "time": "08:00:00", "sid": "s1",
                     "status": "AUTHENTICATED", "assignment": "track 1", "track": 1,
                     "duplicate": False, "city": "=cmd|' /C calc'!A0", "raw": "line"}],
    }
    monkeypatch.setattr(log_trace, "get_trace", lambda c, d, u: trace)
    r = _get(client, "/report/2026-10-16/trace.xlsx?user=a@example.com&track=1")
    assert r.status_code == 200
    assert "zpa-trace-2026-10-16-a@example.com-track1.xlsx" in r.headers["Content-Disposition"]
    wb = load_workbook(io.BytesIO(r.data))
    assert wb.sheetnames == ["Info", "Records", "Sessions", "Tracks", "Merge decisions"]
    city = [c.value for c in wb["Records"][2]][10]
    assert city == "=cmd|' /C calc'!A0"
    assert wb["Records"].cell(row=2, column=11).data_type == "s"
    assert wb["Sessions"].cell(row=2, column=15).data_type == "s"


def _write_report(client, tmp_path, monkeypatch):
    import json
    cfg = client.application.config["ZPA_CONFIG"]
    monkeypatch.setattr(type(cfg), "output_dir", property(lambda self: str(tmp_path)))
    (tmp_path / "zpa-report-2026-10-16.json").write_text(json.dumps({
        "generated_at": "2026-10-17T00:05:12", "timezone": "Europe/Rome",
        "sessions": [{"username": "a@example.com", "date": "2026-10-16",
                      "session_start": "08:00:00", "session_end": "09:00:00",
                      "duration": "01:00:00", "session_ids": ["sidA", "sidB"]}]}))


def test_report_page_has_trace_entry_points(client, monkeypatch, tmp_path):
    _write_report(client, tmp_path, monkeypatch)
    # The sidecar sorts before the full report: it must not be picked up
    (tmp_path / "zpa-report-2026-10-16.a.summary.json").write_text('{"usernames": []}')
    html = _get(client, "/report/2026-10-16").get_data(as_text=True)
    assert 'data-trace="on"' in html and "report_table.js" in html
    assert 'id="trace-drawer"' in html and "trace.js" in html
    assert "onclick=" not in html and "<script>" not in html  # CSP: no inline JS
    # The rows (with the SessionIDs the Trace buttons use) come from the full
    # report, not from the sidecar that sorts first.
    rows = _get(client, "/report/2026-10-16/rows").get_json()
    assert rows["sessions"][0]["session_ids"] == ["sidA", "sidB"]


def test_report_page_without_trace(client, monkeypatch, tmp_path):
    _write_report(client, tmp_path, monkeypatch)
    cfg = client.application.config["ZPA_CONFIG"]
    monkeypatch.setattr(type(cfg), "dashboard_enable_log_trace", property(lambda self: False))
    html = _get(client, "/report/2026-10-16").get_data(as_text=True)
    assert 'data-trace="off"' in html and "trace-drawer" not in html


def test_search_page_has_trace_entry_points(client, monkeypatch, tmp_path):
    _write_report(client, tmp_path, monkeypatch)
    html = _get(client, "/search?q=a@example").get_data(as_text=True)
    assert 'data-trace-date="2026-10-16"' in html and 'id="trace-drawer"' in html
