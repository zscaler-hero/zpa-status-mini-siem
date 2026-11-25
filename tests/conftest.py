"""Shared pytest configuration: add src/ to sys.path so tests can import
the project modules without an editable install.
"""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


# --- Site enrichment helpers (synthetic data only, safe to track) ----------

import json as _json

import pytest

SAMPLE_CATALOG = os.path.join(PROJECT_ROOT, "samples", "network-sites.example.csv")

CATALOG_HEADER = [
    "u_classe_filiale", "u_classe_indirizzamento_filiale", "u_sede_filiale_recapito",
    "u_status", "u_comune", "u_default_gateway", "u_denominazione", "u_indirizzo",
    "u_regione_geografica", "u_tipologia_filiale", "u_subnet_mask",
]


def make_catalog_csv(rows, header=None, encoding="cp1252"):
    """Build catalog bytes. `rows` are dicts keyed by CATALOG_HEADER names."""
    import csv
    import io
    header = header or CATALOG_HEADER
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([r.get(h, "") for h in header])
    return buf.getvalue().encode(encoding)


def site_row(name, nets, status="Attiva", gw="", mask="", type_="Filiale",
             city="CITTA", region="REGIONE", nets2=""):
    return {"u_denominazione": name, "u_classe_indirizzamento_filiale": nets,
            "u_classe_filiale": nets2, "u_status": status, "u_default_gateway": gw,
            "u_subnet_mask": mask, "u_sede_filiale_recapito": type_,
            "u_comune": city, "u_regione_geografica": region}


def filler_sites(n, base="10.200"):
    """n distinct valid sites on base.X.0/24 (to satisfy min_sites)."""
    return [site_row(f"FILLER {i}", f"{base}.{i}.0/24") for i in range(n)]


def write_config(path, sites_dir, **overrides):
    """config.ini with the site enrichment enabled and small thresholds."""
    values = {"enabled": "true", "sites_dir": str(sites_dir), "min_sites": "3",
              "max_drop_pct": "30"}
    values.update({k: str(v) for k, v in overrides.items()})
    lines = ["[general]", "timezone = Europe/Rome", "", "[logging]",
             f"log_dir = {os.path.dirname(str(path))}", "log_file = app.log", "",
             "[sites]"]
    lines += [f"{k} = {v}" for k, v in values.items()]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    return str(path)


def zpa_line(user, sid, status, private_ip, public_ip, trusted, auth, unauth="",
             rx=5_000_000, tx=1_000_000):
    rec = {
        "Username": user, "SessionID": sid, "SessionStatus": status,
        "Version": "4.7.0.168", "PrivateIP": private_ip, "PublicIP": public_ip,
        "CountryCode": "IT", "TimestampAuthentication": auth,
        "TimestampUnAuthentication": unauth, "TotalBytesRx": rx, "TotalBytesTx": tx,
        "Hostname": "HOST-" + user[:4], "Platform": "windows",
        "ClientType": "zpn_client_type_zapp", "TrustedNetworksNames": trusted,
        "City": "Roma",
    }
    return "Nov 10 10:00:00 127.0.0.1  " + _json.dumps(rec)


def session_lines(user, sid, private_ip, trusted, start="2026-11-10T08:00:00.000Z",
                  end="2026-11-10T09:00:00.000Z", public_ip="203.0.113.10"):
    return [
        zpa_line(user, sid, "ZPN_STATUS_AUTHENTICATED", private_ip, public_ip, trusted, start),
        zpa_line(user, sid, "ZPN_STATUS_DISCONNECTED", private_ip, public_ip, trusted,
                 start, end),
    ]


@pytest.fixture
def sites_env(tmp_path):
    """(config path, sites_dir) with enrichment enabled."""
    sites_dir = tmp_path / "sites"
    sites_dir.mkdir()
    cfg = write_config(tmp_path / "config.ini", sites_dir)
    return cfg, sites_dir
