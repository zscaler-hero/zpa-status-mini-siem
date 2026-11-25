"""Network catalog parsing, validation and lookup (src/site_catalog.py).

All data is synthetic: the shipped sample (samples/network-sites.example.csv)
and catalogs built in code by the conftest helpers.
"""

import os
import random
import time

import pytest

import site_catalog as sc
from config import Config

from tests.conftest import (CATALOG_HEADER, SAMPLE_CATALOG, filler_sites, make_catalog_csv,
                      site_row, write_config)


@pytest.fixture
def cfg(tmp_path):
    return Config(write_config(tmp_path / "config.ini", tmp_path / "sites"))


def _cats(catalog):
    return {k: v for k, v in catalog.quality_counts().items() if v}


def _parse(rows, cfg, **kw):
    return sc.parse_catalog(make_catalog_csv(rows, **kw), cfg)


# --- Sample file -----------------------------------------------------------


def test_sample_parses_with_every_quirk(cfg):
    with open(SAMPLE_CATALOG, "rb") as f:
        catalog = sc.parse_catalog(f.read(), cfg)
    assert catalog.counts["sites"] == 25
    assert catalog.counts["rows_inactive"] == 4
    q = _cats(catalog)
    assert q["corrected_spacing"] == 1           # "10.143.40.0 /21", once per row
    assert q["corrected_host_bits"] == 1         # 10.246.159.129/25
    assert q["discarded_no_prefix"] == 1         # bare loopback IP
    assert q["swapped_gateway_mask"] == 1
    assert q["merged_duplicate"] == 1            # SEDE DI LUGANEGA twice
    assert q["ambiguous_network"] == 1           # two VALBRUNA sites on one /29
    assert len(catalog.source_sha256) == 64


def test_sample_lookups(cfg):
    with open(SAMPLE_CATALOG, "rb") as f:
        catalog = sc.parse_catalog(f.read(), cfg)
    r = sc.resolve_ip(catalog, "172.22.101.20")
    assert (r.outcome, r.site, r.site_type, r.city) == (
        "matched", "AG. DI BORGOLAGO 10", "Filiale", "BORGOLAGO")
    # Both rows of the merged site contribute networks (LAN and WiFi).
    assert sc.resolve_ip(catalog, "10.143.75.9").site == "SEDE DI LUGANEGA"
    assert sc.resolve_ip(catalog, "10.98.223.4").site == "SEDE DI LUGANEGA"
    amb = sc.resolve_ip(catalog, "172.20.223.3")
    assert amb.outcome == "ambiguous"
    assert amb.site == "ATM-VAL-46 / Recapito di VALBRUNA"
    assert amb.candidates == ["ATM-VAL-46", "Recapito di VALBRUNA"]
    assert amb.city == "VALBRUNA"
    # Cessata rows are not loaded.
    assert sc.resolve_ip(catalog, "172.17.187.10").outcome == "no_match"


# --- Headers ----------------------------------------------------------------


def test_reordered_and_uppercase_headers_accepted(cfg):
    rows = [site_row("A", "10.1.1.0/24"), site_row("B", "10.1.2.0/24")]
    a = sc.parse_catalog(make_catalog_csv(rows), cfg)
    # Reversed column order, upper-case headers, BOM and spaces around one.
    header = [h.upper() for h in reversed(CATALOG_HEADER)]
    upper_rows = [{h.upper(): v for h, v in r.items()} for r in rows]
    data = make_catalog_csv(upper_rows, header=header)
    first = header[0].encode()
    data = b"\xef\xbb\xbf" + data.replace(first, b"  " + first + b" ", 1)
    b = sc.parse_catalog(data, cfg)
    assert a.counts == b.counts
    assert sc.resolve_ip(b, "10.1.2.9").site == "B"


def test_renamed_required_header_rejected(cfg):
    header = [("location" if h == "site_name" else h) for h in CATALOG_HEADER]
    rows = [dict(site_row("A", "10.1.1.0/24"), location="A")]
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.parse_catalog(make_catalog_csv(rows, header=header), cfg)
    assert exc.value.reason == "missing_column"
    assert "site_name" in exc.value.detail


def test_missing_optional_column_reported(cfg):
    header = [h for h in CATALOG_HEADER if h != "region"]
    catalog = _parse([site_row("A", "10.1.1.0/24")], cfg, header=header)
    assert _cats(catalog)["missing_optional_column"] == 1
    assert catalog.counts["sites"] == 1


# --- Rejections -----------------------------------------------------------


def test_invalid_encoding_rejected(cfg):
    data = make_catalog_csv([site_row("A", "10.1.1.0/24")]) + b"\x81\n"
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.parse_catalog(data, cfg)
    assert exc.value.reason == "encoding"


@pytest.mark.parametrize("data", [b"", b"   \n"])
def test_empty_rejected(cfg, data):
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.parse_catalog(data, cfg)
    assert exc.value.reason == "empty"


def test_header_only_fails_validation(cfg):
    catalog = sc.parse_catalog(make_catalog_csv([]), cfg)
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.validate_catalog(catalog, cfg)
    assert exc.value.reason == "too_few_sites"


def test_truncated_file_rejected_by_threshold(cfg):
    full = make_catalog_csv(filler_sites(20))
    catalog_full = sc.parse_catalog(full, cfg)
    cut = sc.parse_catalog(full[: len(full) * 4 // 10], cfg)
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.validate_catalog(cut, cfg, previous_sites=catalog_full.counts["sites"])
    assert exc.value.reason == "sites_dropped"
    sc.validate_catalog(catalog_full, cfg, previous_sites=20)


def test_size_limit(cfg):
    sc.check_size(1000, cfg)
    with pytest.raises(sc.CatalogRejected) as exc:
        sc.check_size(cfg.sites_max_file_bytes + 1, cfg)
    assert exc.value.reason == "too_large"


# --- Token rules -------------------------------------------------------------


@pytest.mark.parametrize("cell,category", [
    ("10.110", "discarded_truncated"),
    ("172.22.6", "discarded_truncated"),
    ("10.300.1.0/24", "discarded_invalid_octet"),
    ("10.1.1.1", "discarded_no_prefix"),
    ("10.1.0.0/2", "discarded_prefix_too_short"),
    ("10.1.0.0/12", "discarded_prefix_too_short"),
    ("10.1.0.0/40", "discarded_invalid_prefix"),
])
def test_broken_tokens_discarded(cfg, cell, category):
    catalog = _parse([site_row("A", f"10.9.9.0/24 LAN, {cell} X")], cfg)
    assert _cats(catalog).get(category) == 1
    assert len(catalog.sites[0].networks) == 1


def test_corrections_and_labels(cfg):
    cell = "10.1.1.0 / 24 LAN;10.1.2.130/25 WiFi\r\n10.1.3.0/24 NAC VoIP"
    catalog = _parse([site_row("A", cell)], cfg)
    nets = {str(n.network): n.label for n in catalog.sites[0].networks}
    assert nets == {"10.1.1.0/24": "LAN", "10.1.2.128/25": "WiFi", "10.1.3.0/24": "NAC VoIP"}
    q = _cats(catalog)
    assert q["corrected_spacing"] == 1 and q["corrected_host_bits"] == 1


def test_lone_numbers_are_labels(cfg):
    catalog = _parse([site_row("A", "10.1.1.0/24 LAN 2")], cfg)
    assert not any(k.startswith("discarded") for k in _cats(catalog))


def test_min_prefix_configurable(tmp_path):
    rows = [site_row("A", "10.0.0.0/14")]
    strict = Config(write_config(tmp_path / "a.ini", tmp_path))
    loose = Config(write_config(tmp_path / "b.ini", tmp_path, min_prefix_length=12))
    assert sc.parse_catalog(make_catalog_csv(rows), strict).counts["sites"] == 0
    assert sc.parse_catalog(make_catalog_csv(rows), loose).counts["sites"] == 1


def test_truncated_value_complete_elsewhere_is_explained(cfg):
    catalog = _parse([site_row("A", "10.110.16.128/26", nets2="10.110")], cfg)
    entry = [q for q in catalog.quality if q.category == "discarded_truncated"][0]
    assert "10.110.16.128/26" in entry.detail


# --- Gateway + mask -----------------------------------------------------------


def test_gateway_subnet_added(cfg):
    catalog = _parse([site_row("A", "10.1.1.0/24", gw="10.7.7.1", mask="255.255.255.0")], cfg)
    sources = {str(n.network): n.source for n in catalog.sites[0].networks}
    assert sources == {"10.1.1.0/24": "listed", "10.7.7.0/24": "gateway"}


def test_gateway_subnet_can_be_disabled(tmp_path):
    c = Config(write_config(tmp_path / "c.ini", tmp_path, use_gateway_subnet="false"))
    catalog = sc.parse_catalog(make_catalog_csv(
        [site_row("A", "10.1.1.0/24", gw="10.7.7.1", mask="255.255.255.0")]), c)
    assert len(catalog.sites[0].networks) == 1


def test_gateway_only_site_is_usable(cfg):
    catalog = _parse([site_row("A", "", gw="10.7.7.1", mask="255.255.255.0")], cfg)
    assert sc.resolve_ip(catalog, "10.7.7.50").site == "A"


@pytest.mark.parametrize("gw,mask", [("10.7.7.1", "255.0.255.0"), ("10.7.7.1", ""),
                                     ("garbage", "255.255.255.0")])
def test_bad_gateway_mask_discarded(cfg, gw, mask):
    catalog = _parse([site_row("A", "10.1.1.0/24", gw=gw, mask=mask)], cfg)
    assert _cats(catalog)["discarded_gateway_mask"] == 1


def test_gateway_more_specific_reported(cfg):
    rows = [site_row("BIG", "10.5.0.0/16"),
            site_row("SMALL", "10.6.0.0/24", gw="10.5.3.1", mask="255.255.255.0")]
    catalog = _parse(rows, cfg)
    assert _cats(catalog)["gateway_more_specific_than_other_site"] == 1
    # Longest prefix wins with equal priority.
    assert sc.resolve_ip(catalog, "10.5.3.9").site == "SMALL"
    assert sc.resolve_ip(catalog, "10.5.4.9").site == "BIG"


# --- Rows ---------------------------------------------------------------------


def test_inactive_and_status_values(tmp_path):
    rows = [site_row("A", "10.1.1.0/24", status="Cessata"),
            site_row("B", "10.1.2.0/24", status="ATTIVA"),
            site_row("C", "10.1.3.0/24", status="In attivazione")]
    c = Config(write_config(tmp_path / "c.ini", tmp_path,
                            active_status_values="Attiva, In attivazione"))
    catalog = sc.parse_catalog(make_catalog_csv(rows), c)
    assert sorted(s.name for s in catalog.sites) == ["B", "C"]
    assert catalog.counts["rows_inactive"] == 1


def test_inactive_site_sharing_network_does_not_make_ambiguity(cfg):
    rows = [site_row("OLD", "10.1.1.0/25", status="Cessata"),
            site_row("NEW", "10.1.1.0/25")]
    catalog = _parse(rows, cfg)
    assert sc.resolve_ip(catalog, "10.1.1.5").outcome == "matched"


def test_rows_without_network_or_name(cfg):
    rows = [site_row("A", "nessuna rete"), site_row("", "10.1.1.0/24")]
    catalog = _parse(rows, cfg)
    q = _cats(catalog)
    assert q["row_no_network"] == 1 and q["row_no_name"] == 1
    assert catalog.counts["sites"] == 0


def test_same_name_merged_case_insensitive(cfg):
    rows = [site_row("Sede Uno", "10.1.1.0/24", city=""),
            site_row("SEDE  UNO", "10.1.2.0/24", city="ROMA")]
    catalog = _parse(rows, cfg)
    assert catalog.counts["sites"] == 1
    site = catalog.sites[0]
    assert len(site.networks) == 2 and site.city == "ROMA"
    assert sc.resolve_ip(catalog, "10.1.1.1").outcome == "matched"


def test_site_type_normalized_and_shifted_cell_skipped(cfg):
    rows = [site_row("A", "10.1.1.0/24", type_="FILIALE"),
            site_row("B", "10.1.2.0/24", type_="atm remoto"),
            site_row("C", "10.1.3.0/24", type_="PUNTO CONSULENZA"),
            dict(site_row("D", "10.1.4.0/24", type_=""),
                 site_category="10.1.4.0/24")]
    catalog = _parse(rows, cfg)
    types = {s.name: s.type for s in catalog.sites}
    assert types == {"A": "Filiale", "B": "ATM", "C": "Punto Consulenza", "D": ""}


# --- Lookup and trusted-network gate ---------------------------------------------


def test_lookup_outcomes(cfg):
    catalog = _parse([site_row("A", "10.1.1.0/24")], cfg)
    assert sc.lookup("10.1.1.5", "Rete", catalog, cfg).outcome == "matched"
    assert sc.lookup("10.9.9.9", "Rete", catalog, cfg).outcome == "no_match"
    assert sc.lookup("", "Rete", catalog, cfg).outcome == "no_private_ip"
    assert sc.lookup("not-an-ip", "Rete", catalog, cfg).outcome == "no_private_ip"
    assert sc.lookup("10.1.1.5", "", catalog, cfg).outcome == "not_trusted"
    assert sc.lookup("10.1.1.5", "Rete", None, cfg).outcome == "catalog_unavailable"


def test_trusted_gate():
    assert sc.trusted_gate("Rete A", [])
    assert not sc.trusted_gate("", [])
    assert not sc.trusted_gate("  ", [])
    assert sc.trusted_gate("Rete A, Rete B", ["rete b"])
    assert not sc.trusted_gate("Rete A", ["Rete B"])


def test_ambiguous_fields(cfg):
    rows = [site_row("Zeta", "10.1.1.0/24", type_="Recapito", city="ROMA", region="LAZIO"),
            site_row("Alfa", "10.1.1.0/24", type_="Filiale", city="ROMA", region="LAZIO 2")]
    r = sc.resolve_ip(_parse(rows, cfg), "10.1.1.1")
    assert (r.site, r.site_type, r.city, r.region) == (
        "Alfa / Zeta", "Filiale / Recapito", "ROMA", "")


def test_longest_prefix_wins(cfg):
    rows = [site_row("WIDE", "10.1.0.0/20"), site_row("NARROW", "10.1.2.0/27")]
    catalog = _parse(rows, cfg)
    assert sc.resolve_ip(catalog, "10.1.2.3").site == "NARROW"
    assert sc.resolve_ip(catalog, "10.1.2.40").site == "WIDE"


# --- load_current ---------------------------------------------------------------


def test_load_current(cfg, tmp_path):
    catalog, err = sc.load_current(cfg)
    assert catalog is None and err == "missing"
    os.makedirs(cfg.sites_dir, exist_ok=True)
    with open(sc.current_path(cfg), "wb") as f:
        f.write(make_catalog_csv(filler_sites(3)))
    catalog, err = sc.load_current(cfg)
    assert err == "" and catalog.counts["sites"] == 3
    again, _ = sc.load_current(cfg)
    assert again is catalog                       # cached
    broken = Config(write_config(tmp_path / "x.ini", cfg.sites_dir, col_site_name="nope"))
    catalog, err = sc.load_current(broken)
    assert catalog is None and "missing_column" in err


# --- Performance (opt-in) -------------------------------------------------------


@pytest.mark.skipif(not os.environ.get("ZPA_PERF"), reason="set ZPA_PERF=1")
def test_parse_and_lookup_speed(cfg):
    rows = [site_row(f"S{i}", f"10.{i // 250}.{i % 250}.0/24 LAN, 172.16.{i % 250}.{(i // 250) * 32}/27")
            for i in range(1500)]
    data = make_catalog_csv(rows)
    t = time.perf_counter()
    catalog = sc.parse_catalog(data, cfg)
    assert time.perf_counter() - t < 0.2
    rnd = random.Random(1)
    ips = [f"10.{rnd.randrange(8)}.{rnd.randrange(250)}.{rnd.randrange(250)}" for _ in range(30000)]
    t = time.perf_counter()
    for ip in ips:
        sc.resolve_ip(catalog, ip)
    assert time.perf_counter() - t < 1.0


def test_trusted_gate_name_with_comma():
    assert sc.trusted_gate("Rome, HQ", ["Rome, HQ"])
    assert sc.trusted_gate("Corp, Guest", ["guest"])
    assert not sc.trusted_gate("Corp", ["Guest"])
