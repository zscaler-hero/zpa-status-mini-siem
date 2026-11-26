"""`zpa-siem-ctl sites ...` and the sites parts of health/reindex (subprocess)."""

import json
import os
import subprocess
import sys

from tests.conftest import PROJECT_ROOT, SAMPLE_CATALOG, make_catalog_csv, write_config

CTL = os.path.join(PROJECT_ROOT, "src", "zpa_siem_ctl.py")


def _ctl(cfg, *args):
    env = dict(os.environ, PYTHONPATH=os.path.join(PROJECT_ROOT, "src"))
    return subprocess.run([sys.executable, CTL, "--config", cfg, *args], env=env,
                          capture_output=True, text=True, timeout=60)


def _cfg(tmp_path, **kw):
    (tmp_path / "logs").mkdir(exist_ok=True)
    cfg = write_config(tmp_path / "config.ini", tmp_path / "sites", min_sites=5, **kw)
    with open(cfg, "a") as f:
        f.write(f"\n[syslog]\nlog_dir = {tmp_path / 'logs'}\n"
                f"[reports]\noutput_dir = {tmp_path / 'reports'}\n")
    return cfg


def test_disabled_exit_code_but_validate_works(tmp_path):
    cfg = _cfg(tmp_path, enabled="false")
    assert _ctl(cfg, "sites", "status").returncode == 3
    r = _ctl(cfg, "sites", "validate", SAMPLE_CATALOG)
    assert r.returncode == 0 and "VALID" in r.stdout


def test_import_status_lookup_quality(tmp_path):
    cfg = _cfg(tmp_path)
    assert _ctl(cfg, "sites", "status").returncode == 1          # missing
    r = _ctl(cfg, "sites", "import", SAMPLE_CATALOG)
    assert r.returncode == 0 and "accepted" in r.stdout
    st = json.loads(_ctl(cfg, "sites", "status", "--json").stdout)
    assert st["state"] == "ok" and st["current"]["counts"]["sites"] == 25
    r = _ctl(cfg, "sites", "lookup", "172.22.101.20", "--trusted", "Rete")
    assert r.returncode == 0 and "AG. DI BORGOLAGO 10" in r.stdout
    assert _ctl(cfg, "sites", "lookup", "172.22.101.20", "--trusted", "").returncode == 1
    q = json.loads(_ctl(cfg, "sites", "quality", "--json").stdout)
    assert any(e["category"] == "ambiguous_network" for e in q["quality"])
    assert "<- current" in _ctl(cfg, "sites", "history").stdout


def test_rejected_import_exit_code(tmp_path):
    cfg = _cfg(tmp_path)
    bad = tmp_path / "bad.csv"
    bad.write_bytes(make_catalog_csv([]))
    r = _ctl(cfg, "sites", "import", str(bad))
    assert r.returncode == 1 and "too_few_sites" in r.stdout
    assert _ctl(cfg, "sites", "import", str(tmp_path / "nope.csv")).returncode == 2


def test_health_reports_missing_catalog(tmp_path):
    cfg = _cfg(tmp_path)
    r = _ctl(cfg, "health")
    assert r.returncode == 1 and "Sites catalog: MISSING" in r.stdout
    _ctl(cfg, "sites", "import", SAMPLE_CATALOG)
    r = _ctl(cfg, "health")
    assert r.returncode == 0 and "Sites catalog: OK" in r.stdout


def test_reindex_writes_site_names(tmp_path):
    cfg = _cfg(tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    rows = [{"username": "a@x", "site_match": "matched", "site_candidates": ["B"],
             "other_sites": ["A"]},
            {"username": "b@x", "site_match": "no_match", "site_candidates": [],
             "other_sites": []}]
    (reports / "zpa-report-2026-11-10.json").write_text(json.dumps({"sessions": rows}))
    assert _ctl(cfg, "reindex").returncode == 0
    summary = json.loads((reports / "zpa-report-2026-11-10.summary.json").read_text())
    assert summary["site_names"] == ["A", "B"]
    assert summary["usernames"] == ["a@x", "b@x"]


def test_health_flags_catalog_unusable_after_mapping_change(tmp_path):
    cfg = _cfg(tmp_path)
    _ctl(cfg, "sites", "import", SAMPLE_CATALOG)
    with open(cfg) as f:
        text = f.read()
    with open(cfg, "w") as f:
        f.write(text.replace("[sites]\n", "[sites]\ncol_site_name = no_such_column\n"))
    r = _ctl(cfg, "health")
    assert r.returncode == 1 and "UNUSABLE" in r.stdout


def test_help_lists_every_command(tmp_path):
    cfg = _cfg(tmp_path)
    r = _ctl(cfg, "help")
    assert r.returncode == 0
    for cmd in ("health", "regen", "reindex", "test-share", "selftest", "rawlog", "explain",
                "stats", "ingest", "logfiles", "sites fetch", "sites import", "sites options",
                "sites rollback", "install.sh"):
        assert f"{cmd}" in r.stdout, cmd
    r = _ctl(cfg, "help", "sites", "options")
    assert r.returncode == 0 and "--enrich" in r.stdout
    assert _ctl(cfg, "help", "nope").returncode == 2


def test_options_command_and_status(tmp_path):
    cfg = _cfg(tmp_path)
    r = _ctl(cfg, "sites", "options", "--enrich", "off")
    assert r.returncode == 0 and "Enrichment:  off" in r.stdout
    r = _ctl(cfg, "sites", "options", "--share", "everything")
    assert r.returncode == 2
    st = json.loads(_ctl(cfg, "sites", "status", "--json").stdout)
    assert st["options"]["enrich"] is False
    r = _ctl(cfg, "sites", "options", "--reset")
    assert "config.ini defaults" in r.stdout
