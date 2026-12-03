"""Dashboard: /sites page, index banner, report site filter, search by site."""

import json
import os

import pytest

import site_fetch as sf
import site_options
import web_dashboard
from config import Config

from tests.conftest import SAMPLE_CATALOG, write_config

DATE = "2026-11-10"


def _rows():
    base = {"date": DATE, "session_start": "08:00", "session_end": "09:00", "duration": "1h",
            "trusted_network": "Rete", "session_ids": []}
    return [
        dict(base, username="alice@x", site="SEDE A", site_match="matched",
             site_candidates=["SEDE A"], other_sites=["FILIALE B"]),
        dict(base, username="bob@x", site="", site_match="no_match",
             site_candidates=[], other_sites=[]),
        dict(base, username="carol@x", site="ATM C1 / RECAPITO C2", site_match="ambiguous",
             site_candidates=["ATM C1", "RECAPITO C2"], other_sites=[]),
    ]


@pytest.fixture
def app_env(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    rows = _rows()
    (reports / f"zpa-report-{DATE}.json").write_text(json.dumps(
        {"report_date": DATE, "sessions": rows, "timezone": "Europe/Rome"}))
    (reports / f"zpa-report-{DATE}.summary.json").write_text(json.dumps(
        {"date": DATE, "session_count": 3, "has_csv": False, "has_xlsx": False,
         "usernames": ["alice@x", "bob@x", "carol@x"],
         "site_names": ["ATM C1", "FILIALE B", "RECAPITO C2", "SEDE A"]}))
    cfg_path = write_config(tmp_path / "config.ini", tmp_path / "sites", min_sites=5)
    with open(cfg_path, "a") as f:
        f.write(f"\n[reports]\noutput_dir = {reports}\n")
    cfg = Config(cfg_path)
    web_dashboard.app.config["ZPA_CONFIG"] = cfg
    web_dashboard.app.config["TESTING"] = True
    client = web_dashboard.app.test_client()
    with client.session_transaction() as s:
        s["authenticated"] = True
    return client, cfg


def _get(client, url):
    r = client.get(url, base_url="https://localhost")
    return r.status_code, r.get_data(as_text=True)


def test_sites_page_and_banner(app_env):
    client, cfg = app_env
    code, html = _get(client, "/")
    assert 'href="/sites"' in html and "No site catalog loaded yet" in html
    code, html = _get(client, "/sites")
    assert code == 200 and "No catalog accepted yet" in html
    with sf.StateLock(cfg):
        sf.accept_file(SAMPLE_CATALOG, "import", cfg)
    code, html = _get(client, "/sites")
    assert "Data quality" in html and "ambiguous_network" in html
    assert "accepted" in html and "download" not in html.lower()
    assert "Versions" in html and "current</span>" in html
    _, html = _get(client, "/")
    assert "No site catalog loaded yet" not in html


def test_sites_page_404_when_disabled(app_env):
    client, cfg = app_env
    cfg._parser.set("sites", "enabled", "false")
    code, html = _get(client, "/sites")
    assert code == 404
    _, html = _get(client, "/search")
    assert 'href="/sites"' not in html and 'name="by"' not in html


def test_report_page_shell_and_rows(app_env):
    """The page is a shell; the rows (site fields included) come as JSON."""
    client, _ = app_env
    code, html = _get(client, f"/report/{DATE}")
    assert code == 200
    assert 'id="rt-site"' in html and f'data-rows-url="/report/{DATE}/rows"' in html
    assert "alice@x" not in html            # no rows rendered server-side
    r = client.get(f"/report/{DATE}/rows", base_url="https://localhost")
    assert r.status_code == 200 and r.mimetype == "application/json"
    rows = r.get_json()["sessions"]
    assert [s["site_match"] for s in rows] == ["matched", "no_match", "ambiguous"]
    assert rows[0]["other_sites"] == ["FILIALE B"]


def test_report_rows_gzip_and_cache(app_env, tmp_path):
    import gzip
    client, _ = app_env
    url = f"/report/{DATE}/rows"
    r = client.get(url, base_url="https://localhost", headers={"Accept-Encoding": "gzip, br"})
    assert r.headers["Content-Encoding"] == "gzip" and "Accept-Encoding" in r.headers["Vary"]
    assert json.loads(gzip.decompress(r.data))["sessions"][0]["username"] == "alice@x"
    assert r.headers["Cache-Control"] == "no-store"        # security headers still apply
    # A regenerated report replaces the cached body.
    path = tmp_path / "reports" / f"zpa-report-{DATE}.json"
    path.write_text(json.dumps({"report_date": DATE, "sessions": [{"username": "new@x"}]}))
    os.utime(path, ns=(1, 2))
    r = client.get(url, base_url="https://localhost", headers={"Accept-Encoding": "gzip"})
    assert json.loads(gzip.decompress(r.data))["sessions"][0]["username"] == "new@x"


@pytest.mark.parametrize("url", ["/report/2026-11-99/rows", "/report/../rows", "/report/2026-11-10x/rows",
                                 "/report/summary/rows"])
def test_report_rows_unknown_date(app_env, url):
    client, _ = app_env
    assert client.get(url, base_url="https://localhost").status_code == 404


def test_report_rows_need_login(app_env):
    client, _ = app_env
    with client.session_transaction() as s:
        s.clear()
    r = client.get(f"/report/{DATE}/rows", base_url="https://localhost")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_search_by_site(app_env, monkeypatch):
    client, _ = app_env
    _, html = _get(client, "/search?q=filiale&by=site")
    assert "alice@x" in html and "bob@x" not in html
    _, html = _get(client, "/search?q=recapito&by=site")
    assert "carol@x" in html and "alice@x" not in html
    _, html = _get(client, "/search?q=bob")
    assert "bob@x" in html and "alice@x" not in html


def test_search_by_site_skips_dates_via_sidecar(app_env, monkeypatch):
    client, _ = app_env
    loaded = []
    real = web_dashboard.json.load
    monkeypatch.setattr(web_dashboard.json, "load",
                        lambda f: loaded.append(f.name) or real(f))
    _get(client, "/search?q=nowhere&by=site")
    assert loaded and all(p.endswith(".summary.json") for p in loaded)


def _post(client, url, data):
    r = client.post(url, data=data, base_url="https://localhost")
    return r.status_code


def test_options_switch(app_env):
    client, cfg = app_env
    _, html = _get(client, "/sites")
    assert "Site enrichment is <strong>ON</strong>" in html and "Turn enrichment off" in html
    assert _post(client, "/sites/options", {"enrich": "off"}) == 302
    assert site_options.get(cfg)["enrich"] is False
    _, html = _get(client, "/sites")
    assert "Site enrichment is <strong>OFF</strong>" in html and "<fieldset disabled>" in html
    assert _post(client, "/sites/options", {"enrich": "on", "share_report": "sites"}) == 302
    opts = site_options.get(cfg)
    assert opts["enrich"] is True and opts["share_report"] == "sites"
    assert opts["changed_by"].startswith("dashboard:")
    _, html = _get(client, "/")
    assert "Site enrichment: <strong>on</strong>" in html and "report with sites" in html
    assert _post(client, "/sites/options", {"share_report": "all"}) == 400
    cfg._parser.set("sites", "enabled", "false")
    assert _post(client, "/sites/options", {"enrich": "on"}) == 404


def test_download_both_variants(app_env):
    client, cfg = app_env
    reports = cfg.output_dir
    for name, body in ((f"zpa-report-{DATE}.xlsx", b"standard"),
                       (f"zpa-report-{DATE}.sites.xlsx", b"with sites"),
                       (f"zpa-report-{DATE}.csv", b"std csv"),
                       (f"zpa-report-{DATE}.sites.csv", b"sites csv")):
        with open(f"{reports}/{name}", "wb") as f:
            f.write(body)
    for url, body in ((f"/report/{DATE}/download", b"standard"),
                      (f"/report/{DATE}/download/sites", b"with sites"),
                      (f"/report/{DATE}/download/csv", b"std csv"),
                      (f"/report/{DATE}/download/sites/csv", b"sites csv")):
        r = client.get(url, base_url="https://localhost")
        assert r.status_code == 200 and r.data == body, url
    _, html = _get(client, "/")
    assert f"/report/{DATE}/download/sites/csv" in html
    _, html = _get(client, f"/report/{DATE}")
    assert "Excel + sites" in html and "CSV + sites" in html


def test_report_headers_use_catalog_names(app_env):
    client, cfg = app_env
    cfg._parser.set("sites", "col_site_name", "u_denominazione")
    _, html = _get(client, f"/report/{DATE}")
    assert '"Site": "u_denominazione"' in html and '"Site City": "Site City"' in html


def test_search_export_with_sites(app_env):
    import csv
    import io
    client, _ = app_env
    _, html = _get(client, "/search?q=filiale&by=site")
    assert "sites=1" in html and "format=csv" in html
    r = client.get("/search/export?q=filiale&by=site&format=csv&sites=1",
                   base_url="https://localhost")
    assert r.status_code == 200
    assert "zpa-search-site-filiale.sites.csv" in r.headers["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(r.data.decode("utf-8-sig")), delimiter=";"))
    assert [row["Username"] for row in rows] == ["alice@x"]
    assert rows[0]["Site Match"] == "matched" and rows[0]["Other Sites"] == "FILIALE B"
    # The standard variant keeps the standard columns only.
    r = client.get("/search/export?q=filiale&by=site&format=csv", base_url="https://localhost")
    header = r.data.decode("utf-8-sig").splitlines()[0]
    assert "Site Match" not in header and header.startswith("Username;Date;")
    r = client.get("/search/export?q=x&format=xlsx&sites=1", base_url="https://localhost")
    assert r.status_code == 200 and r.mimetype.endswith("spreadsheetml.sheet")


@pytest.mark.parametrize("qs", ["", "q=&format=csv", "q=bob&format=pdf", "q=" + "a" * 257])
def test_search_export_bad_request(app_env, qs):
    client, _ = app_env
    assert client.get("/search/export?" + qs, base_url="https://localhost").status_code == 400


def test_search_export_needs_login(app_env):
    client, _ = app_env
    with client.session_transaction() as s:
        s.clear()
    r = client.get("/search/export?q=bob&format=csv", base_url="https://localhost")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_search_export_xlsx_row_cap(app_env, monkeypatch):
    client, _ = app_env
    monkeypatch.setattr(web_dashboard, "EXPORT_XLSX_MAX_ROWS", 2)
    _, html = _get(client, "/search?q=x")
    assert "format=xlsx" not in html and "format=csv" in html and "up to 2 rows" in html
    r = client.get("/search/export?q=x&format=xlsx", base_url="https://localhost")
    assert r.status_code == 302 and "/search?q=x" in r.headers["Location"]
    r = client.get("/search/export?q=x&format=csv", base_url="https://localhost")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"


def test_search_too_long_query(app_env):
    client, _ = app_env
    code, html = _get(client, "/search?q=" + "a" * 257)
    assert code == 200 and "limited to 256 characters" in html and "sessions found" not in html
