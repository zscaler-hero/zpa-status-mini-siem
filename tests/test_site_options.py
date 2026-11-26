"""Report options (src/site_options.py): enrichment switch and share variant."""

import json
import os
import sys

import pytest

import report_generator
import share_upload
import site_cli
import site_options
from config import Config

from tests.conftest import make_catalog_csv, session_lines, site_row, write_config


@pytest.fixture
def cfg(tmp_path):
    sites_dir = tmp_path / "sites"
    sites_dir.mkdir()
    return Config(write_config(tmp_path / "config.ini", sites_dir))


def test_defaults_come_from_config(cfg):
    opts = site_options.get(cfg)
    assert opts["enrich"] is True and opts["share_report"] == "standard"
    assert opts["source"] == "config.ini"
    assert site_options.enrichment_active(cfg)
    assert site_options.share_variant(cfg) == "standard"


def test_set_and_reset(cfg):
    site_options.set_options(cfg, by="test", share_report="sites")
    opts = site_options.get(cfg)
    assert opts["share_report"] == "sites" and opts["enrich"] is True
    assert opts["source"] == "options.json" and opts["changed_by"] == "test"
    assert site_options.share_variant(cfg) == "sites"
    site_options.set_options(cfg, by="test", enrich=False)
    # Enrichment off: the share always gets the standard report.
    assert site_options.share_variant(cfg) == "standard"
    assert site_options.reset(cfg)["source"] == "config.ini"


def test_bad_values_rejected_and_ignored(cfg):
    with pytest.raises(ValueError):
        site_options.set_options(cfg, by="test", share_report="other")
    path = os.path.join(cfg.sites_dir, site_options.OPTIONS_FILE)
    with open(path, "w") as f:
        json.dump({"enrich": "yes", "share_report": "everything"}, f)
    assert site_options.get(cfg)["source"] == "config.ini"
    with open(path, "w") as f:
        f.write("{not json")
    assert site_options.get(cfg)["enrich"] is True


def test_config_disabled_wins(tmp_path):
    cfg = Config(write_config(tmp_path / "c.ini", tmp_path / "sites", enabled="false"))
    site_options.set_options(cfg, by="test", enrich=True, share_report="sites")
    assert not site_options.enrichment_active(cfg)
    assert site_options.share_variant(cfg) == "standard"


def test_bad_share_report_in_config(tmp_path):
    cfg = Config(write_config(tmp_path / "c.ini", tmp_path / "sites", share_report="both"))
    assert cfg.sites_share_report == "standard"
    assert any("share_report" in e for e in cfg.sites_config_errors())


@pytest.mark.parametrize("variant,expected", [("standard", "zpa-report-2026-11-10.xlsx"),
                                              ("sites", "zpa-report-2026-11-10.sites.xlsx")])
def test_share_upload_sends_chosen_variant(tmp_path, monkeypatch, variant, expected):
    sites_dir = tmp_path / "sites"
    sites_dir.mkdir()
    (sites_dir / "current.csv").write_bytes(make_catalog_csv(
        [site_row("SEDE A", "10.1.1.0/24")]))
    cfg_path = write_config(tmp_path / "config.ini", sites_dir, share_report=variant)
    with open(cfg_path, "a") as f:
        f.write("\n[share]\nenabled = true\nmethod = scp\nformat = xlsx\n")
    log = tmp_path / "zpa.log"
    log.write_text("\n".join(session_lines("u1@example.test", "S1", "10.1.1.5",
                                           ["Rete"])) + "\n")
    sent = []
    monkeypatch.setattr(share_upload, "upload_report",
                        lambda path, config: sent.append(path) or (True, "ok"))
    monkeypatch.setattr(sys, "argv", [
        "report_generator.py", "--config", cfg_path, "--log-file", str(log),
        "--date", "2026-11-10", "--output-dir", str(tmp_path / "out"),
        "--timezone", "Europe/Rome"])
    report_generator.main()
    assert [os.path.basename(p) for p in sent] == [expected]


def test_cli_options(cfg, capsys):
    class Args:
        sites_command = "options"
        enrich = "off"
        share = "sites"
        reset = False
        json = True
    assert site_cli.run(Args, cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enrich"] is False and out["share_report"] == "sites"
    ok, lines = site_cli.health_lines(cfg)
    assert any("Enrichment:  off" in line for line in lines)
    assert any("Share sends: standard" in line for line in lines)


def test_generator_defaults_come_from_given_config(tmp_path, monkeypatch):
    """--config FILE supplies timezone and output_dir (not the default config.ini)."""
    cfg_path = write_config(tmp_path / "config.ini", tmp_path / "sites", enabled="false")
    out = tmp_path / "from-config"
    with open(cfg_path, "a") as f:
        f.write(f"\n[reports]\noutput_dir = {out}\n")
    with open(cfg_path) as f:
        assert "timezone = Europe/Rome" in f.read()
    log = tmp_path / "zpa.log"
    log.write_text("\n".join(session_lines("u1@example.test", "S1", "10.1.1.5", [])) + "\n")
    monkeypatch.setattr(sys, "argv", ["report_generator.py", "--config", cfg_path,
                                      "--log-file", str(log), "--date", "2026-11-10",
                                      "--no-upload"])
    report_generator.main()
    with open(out / "zpa-report-2026-11-10.json") as f:
        assert json.load(f)["timezone"] == "Europe/Rome"
