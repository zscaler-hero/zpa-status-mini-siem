# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**ZPA Status Mini-SIEM** — A lightweight syslog collector, reporting tool, and web dashboard for Zscaler Private Access (ZPA). Receives ZPA session logs via syslog, generates daily Excel and JSON reports on user activity, and provides a web dashboard for historical access and search.

Target platform: **Red Hat Enterprise Linux 9/10**.

## Architecture

```
[ZPA App Connector] --syslog(TCP/514)--> [rsyslog] --> /var/log/zpa/zpa.log
                                                              |
                                         (daily timer) --> [report_generator.py]
                                                              |
                                              ┌───────────────┼───────────────┐
                                              v               v               v
                                        Excel report    JSON report     Share upload
                                        (download)      (dashboard)     (SMB/SCP)

[Web Dashboard] <--HTTPS--> [Flask app] --> reads JSON reports
```

- **Syslog Collection**: rsyslog (RHEL built-in) receives ZPA logs on TCP/514 and writes to `/var/log/zpa/zpa.log`.
- **Log Rotation**: logrotate handles daily rotation with `[syslog] raw_retention_days` retention (asked by install.sh, default 30, minimum 3; written as `rotate N` in `/etc/logrotate.d/zpa`, also by `--configure`; `debug_tools.rotate_count` reads it back), gzip compression, dateext naming. The log trace only works within this window.
- **Session Parser** (`src/session_parser.py`): Shared module for log parsing, session consolidation, and merge logic. Streaming pipeline: `iter_log_records` is a generator (pre-filter on raw line before `json.loads`); `build_sessions` accepts any `Iterable[dict]` and keeps one slim `_SessionAcc` (`__slots__`) per `SessionID` instead of a list of raw events. Peak RAM scales with distinct sessions, not raw records. Python 3.9 compatible.
- **Report Generator** (`src/report_generator.py`): Runs daily (via systemd timer), generates Excel (openpyxl `write_only`) + CSV (`DictWriter` stream) + JSON (per-row stream) + a small `{date}.summary.json` sidecar for the dashboard, uploads to file share, cleans up old reports.
- **Web Dashboard** (`src/web_dashboard.py`): Flask HTTPS app with basic auth, security headers on every response (HSTS, nosniff, X-Frame-Options, Referrer-Policy, no-store) and Secure/HttpOnly/SameSite session cookie, report browsing, user search (`GET /search/export` writes the results as Excel/CSV and their `.sites` variant with the daily report writers, via `report_generator.json_row_to_session`), Excel/CSV download, and an on-demand button to regenerate today's partial report (blocked after a configurable cutoff to avoid colliding with the nightly run). Reads `{date}.summary.json` sidecars for index and search; falls back to full JSON when a sidecar is absent. The report page is a shell: `GET /report/<date>/rows` sends the JSON file as is (gzipped, small LRU keyed by mtime/size) and `static/report_table.js` draws only the visible rows (fixed row height, values via `textContent` only), with the column picker (Light/Medium/Full templates, Reset = Medium, choice in localStorage + one-year `zpa_report_cols` cookie) and text/site filters.
- **Share Upload** (`src/share_upload.py`): Uploads reports to SMB/CIFS or SCP shares (includes best-effort remote delete for selftest cleanup).
- **Management CLI** (`src/zpa_siem_ctl.py`): Health checks, regeneration, share connectivity test, sidecar reindex, end-to-end selftest, and `help` (lists every command from the argparse tree; new commands appear automatically, add them to `_HELP_SECTIONS`). Installed as `zpa-siem-ctl` in `/usr/local/bin/`, linked from `/usr/bin/` (sudo's `secure_path` on RHEL has no `/usr/local/bin`).
- **Debug Tools** (`src/debug_tools.py`): read-only raw-log helpers behind `zpa-siem-ctl rawlog|explain|stats|ingest|logfiles`. Record time = `LogTimestamp` when present, otherwise the rsyslog prefix (production templates have no `LogTimestamp`).
- **Log Trace** (`src/log_trace.py`): rebuilds one user's day with the report code (same files via `find_log_sources`, same `day_window_utc`), collects merge decisions (`build_sessions(..., decisions=[])`), maps every raw record to its track or exclusion reason, reconciles with the on-disk JSON. Like the report, a record belongs to the day of its own `TimestampAuthentication` (ZPA re-authenticates a tunnel inside the same SessionID), never to the day of the SID's first record; other-day records of a kept SID are `other day: DATE (auth TIME)`. Serves `GET /report/<date>/trace?user=` (single-flight scan + small LRU cache) for the dashboard "Log trace" drawer (`static/trace.js`, `static/trace.css`, `templates/_trace_drawer.html`). Dashboard JS lives in `src/static/` only: CSP forbids inline scripts.
- **Site enrichment** (optional, `[sites] enabled`): `src/site_catalog.py` parses the customer network catalog CSV by header name (corrections/discards recorded as quality entries, same-name rows merged) and does a longest-prefix match (listed and gateway+mask networks equal priority; same most-specific network on several sites = `ambiguous`). `src/site_enrichment.py` adds `Site, Site Type, Site City, Site Region, Site Match, Other Sites` after `build_sessions`, only for rows with a Trusted Network. The standard `.xlsx`/`.csv` never change; the enriched variant is `<name>.sites.xlsx`/`.sites.csv` (Site, Site City, Site Region headed with the catalog's column names, `site_labels`), the JSON carries the site fields when on. `src/site_options.py`: runtime switch (enrichment on/off, share variant standard|sites) in `sites/options.json`, set from the dashboard Sites page or `sites options`; config.ini `report_enrichment`/`share_report` (asked by install.sh, which proposes the options.json values and then removes it) are the initial values. `src/site_fetch.py`: daily `sftp` batch fetch (key or `sshpass -e`, pinned/TOFU host key on a dedicated known_hosts; `-o BatchMode=no` must precede `-b`), validation before `os.replace` into `sites/current.csv`, `status.json` attempts, archive + rollback, flock on `sites/.lock`. `src/site_cli.py` = `zpa-siem-ctl sites ...`. Dashboard `/sites`, report site filter, search `by=site` (sidecar `site_names`). The real catalog never goes in the repo, share or dashboard downloads.
- **App Logger** (`src/app_logger.py`): Configures Python `logging` with stdout + `/var/log/zpa-siem/app.log` (rotated daily, 30-day retention via `/etc/logrotate.d/zpa-siem-app`).
- **Config** (`src/config.py`): Reads `/opt/zpa-siem/config.ini` (generated by installer).

## Tech Stack

- **Python 3.12** (RHEL 10.1 system Python)
- **Flask** for web dashboard (HTTPS, session auth)
- **openpyxl** for Excel generation
- **bcrypt** for password hashing
- **python-dotenv** for dev configuration
- **rsyslog** (RHEL built-in) for syslog reception
- **logrotate** (RHEL built-in) for log rotation

## Commands

```bash
# Install on RHEL (as root, interactive)
sudo bash install.sh

# Every command with its options (generated from the argparse tree)
zpa-siem-ctl help [COMMAND [SUB]]
bash install.sh --help

# Manage installation
sudo bash install.sh --configure   # Reconfigure
sudo bash install.sh --install-cert  # Replace HTTPS cert with a CA-issued one (validated, backup kept)
sudo bash install.sh --status      # Show status (includes app log tail)
sudo bash install.sh --uninstall   # Remove

# Generate report manually
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py
# Dry-run (no files written, no upload — for ad-hoc smoke testing)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --dry-run
# Today's partial report (same code path, no share upload — useful before midnight)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --date "$(date +%F)" --no-upload

# Health check and report management
sudo zpa-siem-ctl health              # Check for missing reports
sudo zpa-siem-ctl health --days 7     # Last 7 days only
sudo zpa-siem-ctl regen 2026-04-09    # Regenerate a specific day
sudo zpa-siem-ctl regen --all         # Regenerate all missing

# Production smoke test (no permanent artifacts: dry-run + share marker auto-cleanup)
sudo zpa-siem-ctl selftest                    # Config + log writability + dry-run + share check
sudo zpa-siem-ctl selftest --skip-share       # Skip the share upload check
sudo zpa-siem-ctl test-share                  # Just the share upload (newest report or test marker)

# Inspect the application log
sudo tail -f /var/log/zpa-siem/app.log                  # Live tail
sudo journalctl -u zpa-report.service --since today     # Same content via journald

# Development (local)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python3 src/report_generator.py --log-file logs/zpa-sample.log --output-dir reports/
PYTHONPATH=src python3 src/web_dashboard.py

# Debug / verify the aggregation (read-only on raw logs)
sudo zpa-siem-ctl rawlog --user USER --date YYYY-MM-DD [--records|--raw|--out F|--preserve DIR]
sudo zpa-siem-ctl explain --user USER --date YYYY-MM-DD   # rows <- SessionIDs, merge reasons, diff vs report
sudo zpa-siem-ctl stats --date YYYY-MM-DD                 # volumes + hourly gaps
sudo zpa-siem-ctl ingest                                  # is syslog arriving now?
sudo zpa-siem-ctl logfiles                                # raw log inventory + expiry

# Site enrichment (network catalog)
sudo zpa-siem-ctl sites status|quality|history [--json]
sudo zpa-siem-ctl sites fetch [--dry-run] [--no-retry]   # SFTP, validate, accept
sudo zpa-siem-ctl sites import FILE | validate FILE | rollback VERSION | test-connection
sudo zpa-siem-ctl sites lookup IP [--trusted NAME]
sudo zpa-siem-ctl sites options [--enrich on|off] [--share standard|sites] [--reset]
# Dev: tests build catalogs in code (tests/conftest.py), sample in samples/

# Build distribution zip
bash build-dist.sh

# Run tests
python3 -m pytest tests/
```

## Configuration

Production uses `/opt/zpa-siem/config.ini` (INI format, generated by installer). Dev uses `.env`.
See `config/config.ini.example` for all settings with documentation.

## Project Rules

- **No privileged information** in tracked files: no client names, passwords, IPs, or environment-specific data
- **Replicable**: everything must be installable on a fresh RHEL machine via `install.sh`
- **Documentation**: keep docs up to date with every change
- **Open-source ready**: this repo may be published publicly at any time

## Deployment Model

**Critical constraint**: the team has NO access to the production server. All deployment is done via `install.sh` executed by another team. The install script must be:
- **Interactive**: clear prompts with sensible defaults
- **Idempotent**: safe to run multiple times
- **Self-documenting**: generates documented config.ini
- **Reconfigurable**: `--configure` mode for post-install changes

### What `install.sh` configures:
1. rsyslog: drop-in config to receive ZPA syslog on TCP/514, write to `/var/log/zpa/`; enabled at boot (`systemctl enable rsyslog`)
2. logrotate: daily rotation for `/var/log/zpa/` (`raw_retention_days`, default 30, gzip) and `/var/log/zpa-siem/app.log` (30 days, gzip, copytruncate)
3. App log directory `/var/log/zpa-siem/` (0750)
4. Firewall: open TCP/514
5. Python venv + dependencies in `/opt/zpa-siem/` (vendored or online)
6. HTTPS certificate for dashboard: CA-issued (validated import) or self-signed with SAN/serverAuth
7. systemd timer for daily report generation (and `zpa-sites-fetch.timer` when site enrichment is enabled)
8. systemd service for web dashboard (optional)
9. Configuration file with all settings documented

## Session Processing Logic

1. Filter: only `zpn_client_type_zapp` (real user sessions)
2. Discard: auth probes (duration < 5 seconds)
3. Flag: 2-record sessions under 240 s and 50 KB Rx are connection attempts
4. Merge: consecutive sessions with gap <= 60 seconds (same Trusted Network, same Public or Private IP, or overlap on the same Device; a different Trusted Network does not split when Device, Public IP and Private IP all match one segment, `same_uplink`: a parallel tunnel without TrustedNetworksNames, the row keeps the non-empty value); an open ("In corso") track absorbs only same-device, same-IP sessions; attempt bursts (same IP, gap <= 20 min) collapse into one row; when the newest track refuses a session, earlier tracks of the same day and Device are tried, newest first (`earlier_track`: network flapping, two interleaved laptops)
5. Annotate (no merge): End Date, Track ID, Sessions, Attempts, Last Activity (last Rx growth), End Reason (timeout = idle >= 10 min), Parallel To, Stale Tunnel (timeout row overlapped by a row started after its last activity, or by a same-Device row active after it), Via PSE (26.x twin), Probe Public IP (egress of the sub-5 s probe for PSE rows); optional `trim_stale_end`
6. Convert: timestamps from UTC to configured timezone
7. Output: one row per consolidated session; the 17 legacy columns stay first and unchanged, new ones are appended (`LEGACY_REPORT_COLUMNS`)
8. Optional site enrichment on the final rows (see Site enrichment above); site columns appended after the 27 standard ones in the `.sites` variant only

Day D reads `zpa.log-D`, `-D+1` and `-D+2` (sessions open at the ~03:00 rotation).

## ZPA Log Format

ZPA logs are JSON payloads in syslog lines. Key fields used:
- `Username`, `SessionID`, `SessionStatus`
- `TimestampAuthentication`, `TimestampUnAuthentication`
- `ClientType`, `PublicIP`, `PrivateIP`
- `City`, `CountryCode`, `Hostname`, `Platform`
- `Version`, `TrustedNetworksNames`
- `TotalBytesRx`, `TotalBytesTx`

<!-- COMPOUND-KNOWLEDGE START -->
## Compound Knowledge

- Before planning, search `docs/solutions/` for relevant past solutions using `/speckit.learn-plan`
- Always read `docs/solutions/patterns/critical-patterns.md` before planning or review
- NEVER delete or modify files in `docs/solutions/`, `docs/brainstorms/`, or `compound.local.md`
- After implementation, run `/speckit.review` for multi-agent review then `/speckit.compound` to capture lessons learned
- When resolving a bug or problem, run `/speckit.compound` to document the solution for future reference
- Solution documents in `docs/solutions/` use YAML frontmatter — validate against the schema in `compound.local.md`
<!-- COMPOUND-KNOWLEDGE END -->
