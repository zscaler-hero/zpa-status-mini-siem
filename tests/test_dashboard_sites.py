"""Dashboard: /sites page, index banner, report site filter, search by site."""

import json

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


def test_report_filter_markup(app_env):
    client, _ = app_env
    code, html = _get(client, f"/report/{DATE}")
    assert code == 200
    assert 'id="site-filter-name"' in html
    assert '<option value="FILIALE B">FILIALE B</option>' in html
    assert "data-sites='[\"SEDE A\", \"FILIALE B\"]'" in html
    assert 'data-match="ambiguous"' in html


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
    assert ">u_denominazione</th>" in html and ">Site City</th>" in html
