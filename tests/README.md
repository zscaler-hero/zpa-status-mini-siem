# Tests

The pipeline tests compare the output of the streaming refactor against a set
of golden files produced by the legacy code. Because both the fixture log and
the golden files are derived from real ZPA traffic and contain client PII
(usernames, IPs, hostnames), they are **not tracked in git** — see the project
rule "No privileged information in tracked files" in CLAUDE.md.

## Regenerate fixtures and golden files locally

Place a real (or anonymised) gzipped ZPA log under `logs/`, then:

```bash
mkdir -p tests/fixtures tests/golden

# Extract ~2000 zapp records into the fixture
gunzip -c logs/zpa.log-YYYYMMDD.gz \
    | grep -F '"ClientType": "zpn_client_type_zapp"' \
    | head -2000 > tests/fixtures/sample_small.log

# Generate the golden reports from the fixture using the CURRENT code
# (run this BEFORE any pipeline refactor so the golden captures the
# reference behaviour)
PYTHONPATH=src ZPA_SIEM_CONFIG=config.ini .venv/bin/python3 src/report_generator.py \
    --log-file tests/fixtures/sample_small.log \
    --output-dir tests/golden \
    --date YYYY-MM-DD \
    --no-upload

# Rename outputs to the names the tests expect
cd tests/golden && \
    mv zpa-report-YYYY-MM-DD.csv  sample_small.csv && \
    mv zpa-report-YYYY-MM-DD.json sample_small.json && \
    mv zpa-report-YYYY-MM-DD.xlsx sample_small.xlsx
```

The `YYYY-MM-DD` must match the `REPORT_DATE` constant in
`tests/test_equivalence.py` (currently `2026-04-19`).

## Run the suite

```bash
.venv/bin/python3 -m pytest tests/ -v
```

If `tests/fixtures/sample_small.log` is missing, the equivalence tests will
fail at the subprocess call. The legacy-vs-streaming tests
(`test_session_acc_uses_slots`, `test_report_columns_unchanged`) run without
fixtures.

## Site enrichment tests

They need no fixture: catalogs and syslog lines are built in code
(`tests/conftest.py`: `make_catalog_csv`, `site_row`, `session_lines`,
`write_config` with the neutral default column names) plus the synthetic
`samples/network-sites.example.csv`. The real customer catalog is never used
by the suite.

| File | Covers |
|------|--------|
| `test_site_catalog.py` | Parsing by header name, corrections and discards, longest-prefix lookup, Trusted Network gate |
| `test_site_enrichment.py` | Report run as a subprocess: standard files unchanged, `.sites` variant and its headers, off/switched-off output, formula neutralization |
| `test_site_options.py` | Enrichment switch and share variant (`options.json`, fallbacks, upload of the chosen file) |
| `test_site_fetch.py` | SFTP fetch with fake `sftp`/`ssh-keyscan`: host keys, error classes, size cap, accept/reject, archive, rollback |
| `test_ctl_sites.py` | `zpa-siem-ctl sites ...`, `help`, health/reindex/selftest parts |
| `test_dashboard_sites.py` | Sites page and report options, both downloads, report filter, search by site, search export (four formats, Excel row cap, bad requests, login) |

## Aggregation and search export tests

`test_aggregation_rules.py` builds synthetic records in code for each merge
rule seen in the field (open parallel tunnels, attempt bursts, stale tunnels,
PSE twins, concurrent devices, the parallel tunnel without Trusted Network of
`same_uplink`, network flapping and interleaved devices of `earlier_track`) and checks that `json_row_to_session` undoes the JSON row
mapping. `test_dashboard_sidecar.py::test_search_export_matches_daily_report`
exports every user of the fixture day from the Search page and compares the
CSV and Excel with the daily files (needs the fixture above).

