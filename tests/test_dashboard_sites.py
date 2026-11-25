"""Dashboard: /sites page, index banner, report site filter, search by site."""

import json

import pytest

import site_fetch as sf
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
