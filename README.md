# ZPA Status Mini-SIEM

A lightweight syslog collector and reporting tool for **Zscaler Private Access (ZPA)**.

---

**Copyright (c) 2025 ZHERO srl, Italy**
**Website:** [https://zhero.ai](https://zhero.ai)

This project is released under the MIT License. See the [LICENSE](LICENSE) file for full details.

---

## 🎯 Purpose

Organizations using Zscaler Private Access need visibility into user session activity — who connected, when, from where, and for how long. ZPA's built-in logging streams raw JSON events via syslog, but turning that into actionable daily reports requires parsing, session consolidation, and presentation.

**ZPA Status Mini-SIEM** bridges that gap: it receives ZPA syslog, consolidates raw events into meaningful user sessions, generates daily Excel and JSON reports, and serves a web dashboard for historical browsing and search. Designed for RHEL 9/10, it installs in minutes on air-gapped servers.

## 🏗️ Architecture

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

Optional site enrichment:
[customer SFTP] --(daily timer, sftp)--> /opt/zpa-siem/sites/current.csv
   (or `zpa-siem-ctl sites import FILE`)          |
                                                  v
                     report run --> standard report (unchanged) + <report>.sites.xlsx/.csv
                                    share gets the standard one or the .sites one (dashboard switch)
```

### Components

| Component | Description |
|-----------|-------------|
| **rsyslog** | Receives ZPA syslog on TCP/514, writes to `/var/log/zpa/` (enabled at boot by the installer) |
| **logrotate** | Daily rotation of the raw ZPA logs, retention asked by the installer (default 30 days), gzip compression |
| **report_generator.py** | Streams logs (line-by-line, pre-filter before `json.loads`), consolidates sessions via per-SID accumulators, writes Excel/JSON/CSV + a small `.summary.json` sidecar for the dashboard |
| **web_dashboard.py** | Flask HTTPS dashboard with auth, browse, search (results exportable as Excel/CSV and their `+ sites` variant), download, on-demand partial-report generation. Reads sidecars to render the index without parsing multi-MB JSON files; the report page is drawn in the browser by `static/report_table.js` (virtual rows, column picker with Light/Medium/Full templates) |
| **share_upload.py** | Uploads reports to SMB/CIFS or SCP shares |
| **zpa_siem_ctl.py** | Management CLI: health checks, report regeneration, share upload test, debug commands (`rawlog`, `explain`, `stats`, `ingest`, `logfiles`) |
| **debug_tools.py** | Read-only raw log helpers behind the CLI debug commands |
| **log_trace.py** | Rebuilds a user's day from the raw logs and maps every record to its report row (dashboard "Log trace" drawer) |
| **site_catalog.py** | Optional site enrichment: parses the customer network catalog by header name, corrects or discards broken networks (data-quality report), longest-prefix lookup |
| **site_enrichment.py** | Adds the Site columns to the consolidated report rows; header labels of the `.sites` report variant |
| **site_options.py** | Runtime switch of the site enrichment (on/off, report sent to the share), set from the dashboard or the CLI |
| **site_fetch.py** / **site_cli.py** | Daily SFTP fetch with validation before replacement, history and rollback; `zpa-siem-ctl sites ...` commands |
| **install.sh** | Interactive installer for RHEL 9/10 |

## 🚀 Quick Start

### Install on RHEL 9/10

```bash
# Transfer the zip to the server and extract
unzip zpa-siem-*.zip && cd zpa-siem-*/

# Run the interactive installer (as root)
sudo bash install.sh
```

The installer will prompt for:
- Timezone and max client version filter
- Syslog port and protocol
- Report retention and filename pattern
- Raw ZPA log retention (default 30 days): how far back the log trace and
  the debug commands can go (see [Raw log retention](#raw-log-retention))
- Dashboard credentials (password: at least 12 characters, at least 3 of lowercase, uppercase, digits, symbols)
- File share settings (optional)
- HTTPS certificate: a CA-issued one (recommended) or a self-signed one
- Site enrichment (optional): SFTP source of the network catalog (or `none`
  for manual import only), host key, column mapping (proposed from
  `sites-profile.ini` when it is shipped in the zip), whether to also write
  the report with sites and which report the share receives (standard by
  default)

### Manage

```bash
sudo bash install.sh --status      # Show service status and config
sudo bash install.sh --configure   # Change settings without reinstalling
sudo bash install.sh --install-cert  # Replace the HTTPS certificate with a CA-issued one
sudo bash install.sh --uninstall   # Remove the installation
bash install.sh --help             # Options of the installer (no root needed)
```

### All commands at a glance

```bash
zpa-siem-ctl help                  # every command with its options, grouped
zpa-siem-ctl help regen            # full help of one command
zpa-siem-ctl help sites options    # ... or of a sites subcommand
```

`help` reads the same definitions the commands use, so it is never out of
date. It also lists the other entry points (installer, report generator,
systemd units, application log).

### Health check and report management

After installation, the `zpa-siem-ctl` command is available system-wide. It is
installed in `/usr/local/bin/` with a link in `/usr/bin/`, because `sudo` on
RHEL resets `PATH` to `secure_path`, which leaves `/usr/local/bin` out (an
installation made before the link answers `sudo: zpa-siem-ctl: command not
found`: run `/usr/local/bin/zpa-siem-ctl` directly, or rerun `install.sh`):

```bash
# Check for missing reports (days with logs but no report)
sudo zpa-siem-ctl health

# Check only the last 7 days
sudo zpa-siem-ctl health --days 7

# Regenerate a specific day's report (does NOT upload to share — see test-share)
sudo zpa-siem-ctl regen 2026-04-09

# Regenerate all missing reports at once
sudo zpa-siem-ctl regen --all

# Force-rebuild every day, including those that already have a report
sudo zpa-siem-ctl regen --all --force

# Build dashboard sidecars for reports created before the sidecar feature
# (idempotent — existing sidecars are kept unless --force is passed)
sudo zpa-siem-ctl reindex
sudo zpa-siem-ctl reindex --force
```

> **Note:** `regen` never auto-uploads to the configured file share. Only the
> daily systemd timer pushes reports. Use `test-share` (below) to validate
> connectivity, or upload manually if you need to push a regenerated report.

> **Note:** Every freshly generated report writes a small `{date}.summary.json`
> sidecar (a few KB containing the username list and session count). The
> dashboard reads sidecars to render the index and to pre-filter searches
> without loading the full multi-MB report payload. Run `reindex` once after
> upgrading to populate sidecars for older reports already on disk.

### Production smoke test (selftest)

The `selftest` subcommand runs an end-to-end check of the whole pipeline
**without creating permanent artifacts**. Recommended right after install and
whenever something changes (config edit, share migration, OS upgrade):

```bash
# Full check: config + app log writability + log source + dry-run report + share upload
sudo zpa-siem-ctl selftest

# Skip the share upload step (useful when the share isn't reachable yet)
sudo zpa-siem-ctl selftest --skip-share

# Dry-run on a specific date instead of yesterday
sudo zpa-siem-ctl selftest --date 2026-04-09
```

What it checks:
1. `config.ini` is readable and has all required sections
2. `/var/log/zpa-siem/app.log` is writable (writes a marker, reads it back)
3. `/var/log/zpa/` exists and contains at least one readable `zpa.log*` file
4. **Dry-run report generation** — parses logs and builds sessions in memory,
   but writes **no** Excel/CSV/JSON files and does **not** attempt upload
5. **Share connectivity** — uploads a tiny marker file and then **deletes it
   from the remote share** (best-effort cleanup via `smbclient del` / `ssh rm`).
   If the remote cleanup fails, the marker filename is printed so an operator
   can remove it manually.

Exit code `0` = all checks passed, `1` = at least one check failed.

### Validate file share upload

```bash
# Upload the newest report to the configured share, or generate a tiny test
# file if no reports exist yet. Shows method, target, and auth mode.
sudo zpa-siem-ctl test-share

# Upload a specific file
sudo zpa-siem-ctl test-share --file /opt/zpa-siem/reports/zpa-report-2026-04-09.xlsx
```

The command prints the resolved share configuration (method, target/share path,
auth mode, format) and reports the outcome of the upload. It does not modify
any reports — it only invokes the same `share_upload.py` code path used by the
daily timer.

### Generate a report manually

```bash
# Process yesterday's rotated log (default)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py

# Process a specific date (finds all relevant log files automatically)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --date 2026-04-09

# Process today's active log (for testing)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --log-file /var/log/zpa/zpa.log

# Skip the share upload even if enabled (default for zpa-siem-ctl regen)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --date 2026-04-09 --no-upload

# Dry-run: parse + build sessions in memory only (no files written, no upload)
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --date 2026-04-09 --dry-run
```

Generated Excel and JSON reports are written to `/opt/zpa-siem/reports/` by default
(configurable via `output_dir` in the `[reports]` section of `config.ini`). Files
follow the pattern `zpa-report-YYYY-MM-DD.{xlsx,json,csv}` and are auto-pruned
after `retention_days`. The report just generated is never pruned, so regenerating
a day older than `retention_days` keeps its output (until the next run).

### On-demand partial report (web dashboard)

The dashboard home page exposes a **Generate today's report now** button
(*Refresh today's report* if one already exists). Clicking it runs the same
generator code path against the current day's live log, without uploading to the
share. The midnight cron will replace the partial file with the final daily
report.

Behavior and safeguards:

- Synchronous: the request blocks until the report is built (or fails after a
  5-minute timeout). The button shows "Generating..." while the worker is busy.
- One generation at a time: a per-process `threading.Lock` plus an advisory
  `fcntl.flock` on `<output_dir>/.ondemand-generation.lock` prevent overlap
  with another click or with the scheduled job.
- **Cutoff**: blocked after `[dashboard] on_demand_cutoff` (default `23:45`,
  local timezone) to keep the dashboard out of the way of the midnight cron.
  The button shows a "Paused" pill with the reason during the blocked window.
- No share upload: the partial is for dashboard browsing/search only.
- App log events: `event=ondemand_started`, `event=ondemand_complete`,
  `event=ondemand_blocked`, `event=ondemand_skipped`, `event=ondemand_failed`.

Disable the button entirely via `[dashboard] enable_on_demand = false` in
`config.ini`. The equivalent CLI call is:

```bash
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py \
     --date "$(date +%F)" --no-upload
```

### Report page: columns and large days (web dashboard)

The report page loads the day's rows as JSON (`/report/<date>/rows`, gzipped)
and draws only the rows in view, so a day of 20,000 sessions opens in well
under a second and stays fluid while scrolling, sorting and filtering.

- **Columns**: the *Columns* button opens the list of every column of the
  report, grouped (Session, Network, Client, Site, Traffic), plus three
  templates: **Light** (who, when, from where), **Medium** (the default) and
  **Full** (every column, including End Date, Track ID, Sessions, Parallel To,
  Via PSE, Probe Public IP). **Reset** goes back to Medium. The choice is
  saved in the browser (localStorage plus a one-year cookie holding only the
  column names), so it survives logout and browser restarts; it is per browser
  and per PC. Downloads always contain every column.
- **Filter** box: words matched against user, IPs, device, city, version,
  Trusted Network, end reason, Track ID and site names (all words must match).
  With site enrichment on, the Site and Match selects narrow the rows further.
- **Sort**: click a column header (again to reverse); empty values go last.

Measured on a synthetic day of 20,000 rows, dashboard and browser on the same
PC (old page = every row rendered server-side):

| | Old page | Current page |
|---|---|---|
| Transferred | 30 MB HTML | 15 KB page + 2.3 MB gzipped JSON |
| Table ready | 12.8 s | ~0.3 s |
| Elements in the page | ~608,000 | ~1,500 |
| Sort by user | 1.2 s | 20-40 ms |
| Filter | 0.5 s (site only) | < 60 ms (any text) |

The gzipped body is cached in memory for the last 4 reports opened and
rebuilt when the report file changes (regen, on-demand run).

### Search export (web dashboard)

The Search page lists every session of a user (or of a site) across all
the report days. Above the results, **Excel** and **CSV** export exactly
those rows in the daily report layout (same columns, same order, same
formatting: the files come from the daily report's own writers), so a
user's history can be handed over as one file. When the rows carry site
data, **Excel + sites** and **CSV + sites** add the site columns, as in the
enriched daily files; rows of days generated before the site enrichment
was on have every site column empty, `Site Match` included. Rows are in the
order shown on the page (newest first). Excel is offered up to 50,000 rows
(beyond that it would hold the dashboard for minutes); the CSV has no
limit. The file name is `zpa-search-<user|site>-<query>[.sites].<xlsx|csv>`
and every export is logged in `app.log` (`event=search_export`).

### Application log

All report runs and share uploads write to a persistent log file in addition to
stdout/journald, with a structured summary line on each run:

```
/var/log/zpa-siem/app.log    # Rotated daily, 30-day retention, gzip
```

Inspect activity:

```bash
# Live tail
sudo tail -f /var/log/zpa-siem/app.log

# Summary lines only (one per report run)
sudo grep "event=report_complete\|event=report_failed\|event=upload_" /var/log/zpa-siem/app.log

# Same content also available via journald (no rotation/retention there)
sudo journalctl -u zpa-report.service --since today
```

Summary line format:
```
event=report_complete date=2026-04-09 sessions=4390 excel=zpa-report-2026-04-09.xlsx
  csv=... json=... upload=ok|failed|skipped|disabled duration_ms=14921
```

## 🔍 Debugging and verifying the aggregation

Each report row ("track") is built from many raw ZPA records: ZPA emits a
periodic `AUTHENTICATED` record for every live SessionID and rotates
SessionIDs during a connection, and the report merges them (see
[Session Processing Logic](#-session-processing-logic)). These tools show, for
any row, which raw records produced it and why SessionIDs were merged,
split or discarded. They are read-only on the raw logs.

Two things to know before reading raw records:

- **Time zone.** The `Timestamp*` fields in the payload are UTC; every tool
  converts them to the configured timezone, so times match the report.
- **Record time.** Many ZPA log templates (including the one in production)
  have no `LogTimestamp` field. The tools then use the syslog receive time
  written by rsyslog in front of each line (server local time).

### Log trace drawer (web dashboard)

On the report page and in search results:

- the **Trace** button on a row opens a side drawer focused on that track;
- clicking a **username** opens the same drawer for the user's whole day.

The drawer scans the raw logs of that day on demand (the time depends on the volume of logs; one scan
at a time, results cached) and shows:

| Section | What it tells you |
|---------|-------------------|
| Reconciliation banner | Whether the rows rebuilt now from the raw logs match the report on disk. A typical difference: the report was generated at 00:05 while a session was still open ("In corso") and its `DISCONNECTED` arrived later. Regenerate with `zpa-siem-ctl regen DATE` |
| Day timeline | One lane per track, one bar per SessionID; excluded SessionIDs in a muted lane |
| Merge decisions | For every SessionID, in processing order: joined track N (same Public IP / same Private IP / overlap on the same device / attempt burst / same device and uplink with a different Trusted Network) or started a new track (gap > 60s, Trusted Network changed, no IP in common, overlap from another device, open track on another network or device) |
| Tracks: Activity | Last activity, end reason (timeout chips in amber), stale tunnel, attempts, via PSE, probe egress IP, parallel tracks |
| Sessions | Every SessionID with its verdict (kept, auth probe < 5s, excluded ClientType, version filter, belongs to another day) |
| Records | Every raw record with the track it contributed to, or why it was excluded; records whose payload repeats an earlier one of the same SessionID are flagged as repeats; the original syslog line is one click away |

Exports (from the drawer, for the selected track or the whole day): raw
records as Excel (sheets Records, Sessions, Tracks, Merge decisions; every
record keeps its original syslog line) and CSV, original lines as `.log`,
full trace as JSON. Values coming from the logs are always written as text,
never as spreadsheet formulas.

Notes:

- Only dates whose raw logs are still on the server can be traced
  (logrotate keeps `raw_retention_days`, default 30; reports are usually
  kept longer). For older dates the
  drawer shows only the report rows, flagged as no longer verifiable.
- Records received after the report was generated are marked **late**: the
  nightly run could not see them, which explains most mismatches.
- A record belongs to the day of its own `TimestampAuthentication`, as in the
  report. ZPA re-authenticates long-lived tunnels inside the same SessionID
  (new `TimestampAuthentication`, no `DISCONNECTED`): the records of that
  SessionID authenticated on another day are listed apart, as
  `other day: DATE (auth TIME)`. Such a row stays "In corso" and its
  `Last Activity` (with the date) is the last traffic before the
  re-authentication.
- The rebuild uses the same files and code as `report_generator.py`, so a
  "match" means the report is reproducible from the logs.
- Every access is written to the application log (`event=trace_view`).
- Disable it with `[dashboard] enable_log_trace = false`.

### CLI debug commands

```bash
# Raw records of a user in a time window (local time), one line per SessionID
# with the report verdict. Default view hides non-zapp clients (--all-clients).
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16
sudo zpa-siem-ctl rawlog --user m.rossi@example.com \
     --from "2026-10-16 13:00" --to "2026-10-16 18:00"

# Every record under each SessionID (status, IPs, bytes)
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16 --records

# Original syslog lines (pipe-friendly), or saved to a file with its sha256
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16 --raw | less
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16 \
     --out /root/evidence/m.rossi-20261016.log

# Evidence: copy the source log files and append their hashes to SHA256SUMS
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16 \
     --preserve /root/evidence-20261016

# A single SessionID (from the drawer or the report JSON)
sudo zpa-siem-ctl rawlog --session-id 5rKx8fav+3xHanfVzAka --date 2026-10-16

# Rebuild a user's rows for a day: which SessionIDs form each row, which were
# dropped and why, and whether the report on disk matches
sudo zpa-siem-ctl explain --user m.rossi@example.com --date 2026-10-16

# Same trace as the dashboard drawer, as Excel (Records with the original
# syslog line, Sessions, Tracks, Merge decisions) or JSON
sudo zpa-siem-ctl explain --user m.rossi@example.com --date 2026-10-16 \
     --xlsx /root/evidence/m.rossi-20261016.xlsx
sudo zpa-siem-ctl explain --user m.rossi@example.com --date 2026-10-16 --json > trace.json

# Volume of a day: client types, statuses, users, records per hour.
# Hours without any record are flagged as GAP (syslog outage?).
sudo zpa-siem-ctl stats --date 2026-10-16

# Is syslog arriving right now? rsyslog, listener, connected senders,
# age of the last record, log growth over 5 seconds, free disk space
sudo zpa-siem-ctl ingest

# Raw log files, the day each one covers and when logrotate will delete it
sudo zpa-siem-ctl logfiles
```

Exit codes: `rawlog` returns 2 when nothing matches; `explain` returns 3 when
the report on disk differs from the rebuilt rows; `stats` and `ingest` return
1 when they find a gap or a failed check, so they can be used in scripts.

**Raw logs expire after `raw_retention_days` (default 30).** If a row may
become a matter of dispute, preserve the source files with `rawlog
--preserve` before `logfiles` shows them as expiring.

### Raw log retention

The reports are kept `retention_days` (default 180), the raw ZPA syslog
files only `raw_retention_days` (default 30): a report older than that can
still be opened and downloaded, but the log trace drawer and `rawlog`,
`explain`, `stats` have nothing left to read. To trace further back, keep the
raw logs longer:

```bash
sudo bash install.sh --configure   # "Raw ZPA log retention (days)", e.g. 90
sudo zpa-siem-ctl logfiles         # keep count and expiry of each file
```

The installer writes the value to `config.ini` (`[syslog]
raw_retention_days`) and to `/etc/logrotate.d/zpa` (`rotate N`). Before
asking it shows the average size of the compressed days already on disk and
the free space on `/var/log/zpa`, to size the disk: days x average size,
plus one uncompressed day. Lowering the value deletes the extra files at the
next rotation. The minimum is 3 (day D also reads the files of D+1 and D+2).
Editing `/etc/logrotate.d/zpa` by hand works too, but the next
`install.sh --configure` rewrites it from `config.ini`.

## 🛠️ Development Setup

```bash
# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run report generator against sample data
PYTHONPATH=src python3 src/report_generator.py \
  --log-file logs/zpa-sample.log \
  --output-dir reports/ \
  --timezone Europe/Rome

# Run web dashboard (dev mode)
PYTHONPATH=src python3 src/web_dashboard.py

# Run tests
python3 -m pytest tests/ -v
```

## ⚙️ Configuration

All settings are stored in `/opt/zpa-siem/config.ini` (generated by the installer).
See `config/config.ini.example` for all options with documentation.

| Section | Key Settings |
|---------|-------------|
| `general` | timezone, max_client_version, trim_stale_end |
| `syslog` | port, protocol |
| `logging` | log_dir, log_file (application log, default `/var/log/zpa-siem/app.log`) |
| `reports` | output_dir (default `/opt/zpa-siem/reports`), schedule, retention_days, filename_pattern |
| `dashboard` | enabled, port, username, password_hash, session_timeout, enable_on_demand, on_demand_cutoff |
| `share` | enabled, method (smb/scp), credentials |
| `sites` | enabled, SFTP source and host key, column mapping, acceptance thresholds, report options `report_enrichment` / `share_report` (asked by the installer) (see [Site enrichment](#-site-enrichment)) |

### Version Filter

The `max_client_version` setting filters out noise from virtual machines or test environments that report unusually high version numbers (e.g., `25.4.3`). Set it to the maximum expected major version of real Zscaler Client Connector installations (default: `10`). Set to `0` to disable filtering.

### File Share Upload

When share upload is enabled, the daily timer pushes the generated report to a
remote location. Two methods are supported:

**SMB / CIFS** (Windows file shares)
- Requires `samba-client` (uses the `smbclient` CLI)
- Configured via `smb_share`, `smb_username`, `smb_password`, `smb_domain`

**SCP** (any SSH-reachable host) — connection is built from discrete fields:
- `scp_host` — hostname or IP (required)
- `scp_port` — SSH port (optional, default 22)
- `scp_path` — remote directory (required)
- `scp_username` — optional
- `scp_password` — optional

Two authentication modes:
- **SSH key** (recommended): leave `scp_password` empty. The runtime user
  (root, by default) must have an SSH key authorized on the remote host.
  Test once manually so the host key is in `known_hosts`.
- **Username + password**: set `scp_username` and `scp_password`. The installer
  will install `sshpass` (from EPEL on RHEL) and use it to inject the password
  securely via the `SSHPASS` environment variable. The first connection
  auto-trusts the remote host key (`StrictHostKeyChecking=accept-new`).

With [site enrichment](#-site-enrichment) on, the share receives the standard
report or the `.sites` one, as chosen on the dashboard Sites page
(`share_report`); `test-share` picks the newest file of that same version.

Use `zpa-siem-ctl test-share` after configuring to validate the upload before
relying on the daily timer. The `regen` subcommand never uploads — keep using
`test-share` for ad-hoc verification.

## 🏢 Site enrichment

Optional (disabled by default). When enabled, each run writes, next to the
standard report (which never changes), a second one with six more columns
telling **from which customer site** the user connected:
`<report>.sites.xlsx` and `<report>.sites.csv`.

| Column | Content |
|--------|---------|
| `Site` | Site name; for an ambiguous match all candidates joined with ` / ` |
| `Site Type` | Normalized type (Filiale, Sede, ATM, Recapito...) |
| `Site City`, `Site Region` | From the catalog (empty when ambiguous candidates differ) |
| `Site Match` | `matched`, `ambiguous`, `no_match`, `no_private_ip`, `not_trusted`, `catalog_unavailable` |
| `Other Sites` | Sites of the row's other private IPs (rows that merged sessions from several sites) |

`Site`, `Site City` and `Site Region` carry a catalog value as it is, so in
the files they are headed with the catalog's own column names (`col_site_name`,
`col_city`, `col_region`). A name already used by another report column (the
neutral default `city` against `City`) keeps the fixed name above.

### Switching it on and off, and what goes to the share

Two options change at run time, from the dashboard **Sites** page (Report
options) or with `zpa-siem-ctl sites options`:

- **Enrichment on/off**: off means only the standard report is written (an
  enriched file left by an earlier run of the same day is removed when the day
  is regenerated). The catalog keeps updating either way.
- **Report sent to the share**: `standard` (default) or `sites`. With
  enrichment off the share always gets the standard report. The enriched file
  keeps its own name (`.sites.xlsx` or `.sites.csv`, per `[share] format`).

Both versions are downloadable from the dashboard ("Excel + sites", "CSV +
sites"). The choice is stored in `<sites_dir>/options.json`; until it is first
changed, `report_enrichment` and `share_report` in config.ini apply.
`install.sh` (full run or `--configure`) proposes the values in use, including
dashboard choices, writes the answers to config.ini and removes
`options.json`, so the installer answers are the ones that apply.
Changes apply from the next run (nightly, `regen` or "Generate today's
report now").

```bash
sudo zpa-siem-ctl sites options                       # show
sudo zpa-siem-ctl sites options --enrich off
sudo zpa-siem-ctl sites options --enrich on --share sites
sudo zpa-siem-ctl sites options --reset               # back to config.ini
```

The site comes from the customer **network catalog**, a CSV export with one
row per site (name, type, status, city, region, networks, default gateway and
mask), fetched daily via SFTP. Disabled means the reports keep exactly the
previous columns, byte for byte; the standard report is the same whether the
enrichment is on or off.

### How the site is found

1. Only rows with a **Trusted Network** are looked up (on an untrusted network
   the private IP is a home or hotel LAN): otherwise `not_trusted`. With
   `trusted_networks` set, only those names enable the lookup.
2. The row's `Main Private IP` is matched against every network of every
   active site, **longest prefix wins** (a /27 beats the /21 around it).
   Networks listed in the catalog and the subnet derived from default
   gateway + mask have the same priority.
3. When the most specific network belongs to several sites the row is
   `ambiguous` and lists every candidate: no hidden tie-break.

The catalog is read **by column name** (order and case do not matter; see
`col_*` in `config.ini`). The built-in defaults are neutral names
(`site_name`, `networks`, `status`...). The real mapping of a customer
export goes in a `sites-profile.ini` (a `[sites]` section with the `col_*`,
`active_status_values` and `site_type_map` keys) placed next to
`install.sh`: the installer proposes those values as defaults. The file is
git-ignored and `build-dist.sh` ships it in the zip when present. Each network cell may hold several networks with
labels (`10.1.1.0/24 LAN, 10.1.2.0/24 WiFi`). Broken values are corrected when
the intent is clear (spaces inside, host bits set, gateway and mask swapped)
or discarded (truncated, octet above 255, no prefix, prefix shorter than
`min_prefix_length`). Rows of the same site are merged. Everything corrected
or discarded is listed in the **data-quality report**.

### Setup

```bash
sudo bash install.sh --configure    # "Site Enrichment" block (full install on first deploy)
```

The installer asks for the SFTP host, user, remote file (or directory +
pattern, newest match wins), authentication and host key check, then the two
report options (see [Switching it on and off](#switching-it-on-and-off-and-what-goes-to-the-share)):
"Write the report with sites (enrichment) too?" and, when yes, "Report sent to
the share: standard (unchanged) or sites". With `standard` the share keeps
getting exactly the report it got before.

- **Key** (recommended): the installer can generate an ed25519 key pair and
  prints the public key to send to the SFTP server owner.
- **Password**: stored in `config.ini` (mode 0600), passed to `sftp` only via
  the `SSHPASS` environment variable (`sshpass -e`); never on a command line
  or in a log.
- **pinned** host key (recommended): paste the `SHA256:...` fingerprint
  supplied by the server owner. Pressing Enter on an empty value scans the
  server and shows the offered keys, so they can be compared. Only a key with
  that fingerprint is ever trusted. **tofu** trusts the first key seen and
  fails if it changes later.

First load and checks:

```bash
sudo zpa-siem-ctl sites test-connection    # connect, authenticate, see the remote file
sudo zpa-siem-ctl sites fetch              # download, validate, make current
sudo zpa-siem-ctl sites status
sudo zpa-siem-ctl sites lookup 10.1.2.3 --trusted "Corporate"   # which site, which network
```

Without an SFTP server yet, answer `none` to the SFTP host: no fetch timer
is installed and the catalog is loaded by hand (validated the same way).
To try it, import a file by hand. A synthetic example is in
`samples/network-sites.example.csv` (25 sites, all the quirks above):

```bash
sudo zpa-siem-ctl sites validate samples/network-sites.example.csv   # read-only
sudo zpa-siem-ctl sites import /path/to/catalog.csv
```

### Daily fetch and safety

`zpa-sites-fetch.timer` runs at `fetch_schedule` (default 23:30, before the
00:05 report). A downloaded file becomes current **only if** it decodes, has
every required column, has at least `min_sites` usable sites and does not lose
more than `max_drop_pct` % of the current sites. Otherwise it is rejected and
the previous catalog stays in use; the attempt and its reason are recorded.
Connection errors are retried (`fetch_retries` x `fetch_retry_delay_seconds`).
If no catalog can be loaded at report time the report is still produced, with
`Site Match = catalog_unavailable`.

The catalog stays on the server: it is never uploaded to the share nor
offered for download by the dashboard. Catalog values are treated as
untrusted text: control characters are stripped, Excel cells are always
written as text (for every column, also with the feature disabled: a
device name starting with `=` was a formula before; displayed values do
not change), and in the CSV a value starting with `=`, `+`, `-` or `@`
gets a leading `'` so spreadsheet programs never run it as a formula.
An invalid `[sites]` value never stops the nightly report: the rows get
`catalog_unavailable` and `health`, `selftest` and `sites status` name the
setting.

### Commands

```bash
sudo zpa-siem-ctl sites status [--json]          # current catalog, age, last attempts
sudo zpa-siem-ctl sites quality [--category C]   # data-quality report (fix these at the source)
sudo zpa-siem-ctl sites fetch [--dry-run] [--no-retry]
sudo zpa-siem-ctl sites history                  # archived versions
sudo zpa-siem-ctl sites rollback 20261118        # re-validate an archived version and make it current
sudo zpa-siem-ctl sites import FILE              # load a local file (same validation as the fetch)
sudo zpa-siem-ctl sites validate FILE [--json]   # check a file, change nothing
sudo zpa-siem-ctl sites lookup IP [--trusted N]  # which site and network an IP resolves to
sudo zpa-siem-ctl sites test-connection          # SFTP login and remote file, no download
sudo zpa-siem-ctl sites options [--enrich on|off] [--share standard|sites] [--reset]
```

Exit codes: 0 ok, 1 failed or rejected, 2 usage error, 3 feature disabled.
`zpa-siem-ctl health` and `selftest` include the catalog (missing, no successful
check for `max_age_days`, last attempt rejected, unusable with the current
settings) and say since when its content is unchanged. Archived versions are kept
`archive_retention_days` (default 30, like the raw logs, so a regenerated old
day can be explained); regenerating a day always uses the current catalog.

### Dashboard

- **Sites** page: catalog state and age, counts, data-quality report with
  filters, last update attempts. The home page shows a banner when the
  catalog is missing, stale or the last update was rejected.
- **Report options** on the Sites page: enrichment on/off and the report sent
  to the share (see above).
- Report list and report page: "Excel + sites" and "CSV + sites" downloads
  next to the standard ones when the enriched files exist.
- Report page: Site columns (in the Light, Medium and Full templates, see
  [Report page](#report-page-columns-and-large-days-web-dashboard)) plus a
  filter by site and by match outcome.
- Search: **by site** (any part of the name; main or other sites), with the
  four exports of the results (see
  [Search export](#search-export-web-dashboard)).

## 🔒 Dashboard Security

### HTTPS certificate

By default the installer generates a **self-signed** certificate (with SAN,
`keyUsage` and `extendedKeyUsage=serverAuth`). Browsers and vulnerability
scanners flag any self-signed certificate (for example "Self-Signed
Certificate", "Signature Verification Failed", "Improper Usage"): the only
real fix is a certificate issued by a CA the clients trust, typically the
company internal PKI.

1. Request a server certificate from the CA for the dashboard FQDN (and IP, if
   users reach it by IP): SAN must contain the names used in the URL,
   Extended Key Usage `serverAuth`.
2. Copy to the server the certificate, the unencrypted private key and the
   intermediate chain, in PEM format.
3. Run `sudo bash install.sh --install-cert` and give the three paths.

The script checks that the files are valid PEM, that the key matches the
certificate and that the certificate is not expired; only then does it replace
`/opt/zpa-siem/certs/cert.pem` and `key.pem` (keeping a `*.bak-<timestamp>`
copy of the previous pair) and restart the dashboard. On any error the current
certificate is left unchanged. The same choice is offered during the full
install.

### HTTP hardening

Every dashboard response, redirects and errors included, carries:

| Header | Value |
|--------|-------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Cache-Control` | `no-store` (downloads and exports included) |

The session cookie is `Secure`, `HttpOnly` and `SameSite=Lax`. The login form
has `autocomplete="off"` on the form and on both fields. Modern browsers
ignore it for password fields: on shared workstations disable password saving
in the browser policy as well.

Verify from any host that reaches the dashboard:

```bash
curl -skL -o /dev/null -D - https://<dashboard-host>:8443/ | grep -iE 'strict-transport|x-content-type'
```

The code changes reach an existing server with a full `sudo bash install.sh`
run (idempotent: it keeps config, password hash and certificate);
`--configure` alone does not copy the application files.

## 🌐 ZPA Log Stream Configuration

In the ZPA Admin Portal, configure the NSS feed **Log Stream Content** with this template
(the trailing `\n` is required):

```
{"Username": %j{Username},"SessionID": %j{SessionID},"SessionStatus": %j{SessionStatus},"Version": %j{Version},"PrivateIP": %j{PrivateIP},"PublicIP": %j{PublicIP},"CountryCode": %j{CountryCode},"TimestampAuthentication": %j{TimestampAuthentication:iso8601},"TimestampUnAuthentication": %j{TimestampUnAuthentication:iso8601},"TotalBytesRx": %d{TotalBytesRx},"TotalBytesTx": %d{TotalBytesTx},"Hostname": %j{Hostname},"Platform": %j{Platform},"ClientType": %j{ClientType},"TrustedNetworksNames": [%j(,){TrustedNetworksNames}],"City": %j{City}}\n
```

> **Path**: ZPA Admin Portal > Configuration > Log Receivers > edit feed > Log Stream Content

## 🧠 Memory model

The report generator was designed for VMs with limited RAM facing large-scale
ZPA deployments (10k+ users, tens of millions of log records per day):

- Log files are read **line-by-line**; lines that do not contain the
  `zpn_client_type_zapp` marker are dropped before `json.loads`, avoiding
  the dict allocation entirely.
- Records are streamed through generators — no intermediate `list[dict]` of
  all records is ever materialised.
- Session consolidation keeps one slim accumulator (`__slots__` class) per
  `SessionID`, not the raw event list. Peak RAM scales with the number of
  distinct sessions (tens of thousands), not raw events (millions).
- Excel output uses openpyxl's write-only mode; JSON output is written
  row-by-row; CSV streams via `csv.DictWriter`.
- The dashboard reads `{date}.summary.json` sidecars to render the index and
  to pre-filter username searches, avoiding multi-MB JSON loads on every
  request. The report page never parses the day's JSON on the server: it
  sends the file gzipped (cached for the last 4 reports, a few MB) and the
  browser draws only the visible rows.

Measured peak RSS on a real two-file day of logs (~1.4M records, 4.4k user
sessions): **~62 MB**.

## 📊 Session Processing Logic

ZPA emits one event per `SessionID` change, and a single physical user session
typically generates many `SessionID` events: rotation every few minutes, dual
App Connector tunnels, network reconfigurations during the day, Public Service
Edge / Private Service Edge transitions, post-network-change tunnel teardown.
A naive "one row per SessionID" view produces 30 to 100 rows for a single
workday for a single user. The pipeline below consolidates raw events into a
small set of meaningful user sessions. A real example: 1039 raw events for one
user on one day collapse into 2 rows in the final report.

### Stage 1: Filtering

A raw event is kept only if all three hold:

1. `ClientType == zpn_client_type_zapp` (real Zscaler Client Connector sessions,
   excludes machine tunnels and connector-internal events).
2. `Version` major number `<= max_client_version` (drops VM/test noise like
   version `25.x.x`; configurable, default `10`).
3. `TimestampAuthentication` falls inside the target day in the configured
   timezone (so a session that authenticated at 23:50 UTC is correctly assigned
   to the corresponding local day).

Events are grouped by `SessionID`. Each group becomes a **candidate session**.
Candidates with duration `< 5 seconds` are discarded as authentication probes
(short reconnect attempts that never carry user traffic).

Candidates that pass the 5 s filter but carry only the AUTHENTICATED and
DISCONNECTED records (no 240 s heartbeat), last under 240 s and received
under 50 KB are kept and flagged as **connection attempts**: a client that
authenticates and loses the tunnel within seconds, typically a laptop in
standby or on an unstable Wi-Fi, retrying every minute for hours.

The raw files read for a day D are `zpa.log-D` (00:00 to ~03:00),
`zpa.log-(D+1)` (~03:00 to 23:59) and, when present, `zpa.log-(D+2)`: a
session authenticated on D and still open at the ~03:00 rotation has its
DISCONNECTED there. The nightly run (00:05 of D+1) cannot see it yet, so a
session still open at midnight stays `In corso` until the day is regenerated
(`zpa-siem-ctl regen D --force`).

### Stage 2: Merge rules

Candidate sessions are sorted by `(Username, Date, Session Start)` and walked
left-to-right. Two consecutive candidates `current` and `next` merge into a
single consolidated row when **all** of these hold:

- same `Username` and same `Date`
- same `TrustedNetworksNames` (the strongest signal of "physical location",
  no merge across Trusted/Untrusted boundaries), with one exception: see
  **Parallel tunnel without Trusted Network** below
- effective gap `<= 60s`, where the effective gap is `next.start - max(end_dt
  across the chain)` and a negative value means temporal overlap

AND **at least one** of these reasons holds:

| Reason | Description |
|---|---|
| **Same uplink** | `next.PublicIP` matches a `PublicIP` already in the chain. The original case: ZPA rotated the SessionID without changing the network path. |
| **Same client interface** | `next.PrivateIP` matches a `PrivateIP` already in the chain. Typical of a Public Service Edge ↔ Private Service Edge transition: the client's local interface is unchanged, but the egress path was rebound to a different connector. |
| **Temporal overlap** | `next.start < max(chain.end)` on the **same Device**. ZPA keeps the previous tunnel "alive" after a network change, so old and new tunnels coexist; the user is already on the new one. An overlap from another device is a concurrent access and is never merged (`device_changed`). |

If the gap exceeds 60 seconds, no merge regardless of IP commonality. If
`TrustedNetworksNames` changes, no merge regardless of timing, except for the
parallel tunnel case below.

The candidate is compared first with the newest track of the user's day.

Four more rules:

- **Earlier track** (`earlier_track`): when the newest track refuses the
  candidate, the earlier tracks of the same day and the **same Device** are
  tried too, newest first, with the same rules (only those still open or
  ended within the gap). Without it a device that flaps between two networks
  (office LAN and a phone hotspot) or a user with two laptops interleaves
  the tracks, and every switch started a new row even though the candidate
  continued an existing one. Another device is never joined this way, even
  behind the same NAT. See Example J.

- **Parallel tunnel without Trusted Network** (`same_uplink`): a device can
  keep two ZPA tunnels up at once from the same network, and only one of
  them may carry `TrustedNetworksNames` (the other arrives empty, with the
  same Public and Private IP). The Trusted Network is then an attribute of
  the tunnel, not of the network, so a different value does not split the
  row when the **Device, Public IP and Private IP** all match one segment
  of the chain. The row keeps the non-empty Trusted Network. A real change
  of network has other IPs and still starts a new row
  (`trusted_network_changed`), and another device is never merged.

- **Open track** (`In corso`, no DISCONNECTED yet): there is no gap to
  measure, the next candidate is concurrent. It joins the open track only on
  the same Device, same Trusted Network and same Public or Private IP (two
  parallel tunnels of one device on one uplink); never on overlap alone.
  Without this rule two tunnels opened in the same second and both still
  open at report time produced two rows identical but for the bytes.
- **Attempt burst**: a connection attempt joins a row made only of attempts
  when it comes from the same Public or Private IP, same Trusted Network,
  within 20 minutes (`attempt_burst`). Hours of flapping become one row with
  its `Attempts` count instead of dozens of rows. A real session never
  absorbs attempts beyond the normal 60 s rules.

### Stage 2b: Reading aids (nothing is merged here)

After the merge, every row gets columns that explain it, appended after the
original 17 so that loaders reading by position keep working:

| Column | Meaning |
|---|---|
| `End Date` | Date of `Session End` (differs from `Date` when the row ends after midnight). Empty while `In corso`. |
| `Track ID` | First SessionID of the row. Unique per report row (each SessionID belongs to exactly one row) and stable across regenerations: use it as the row key when loading the report into a database. |
| `Sessions` / `Attempts` | SessionIDs merged into the row, and how many of them are connection attempts. |
| `Last Activity` | Last time the row's `Bytes Rx` grew (heartbeat or DISCONNECTED time). `Bytes Tx` grows by ~4 KB per heartbeat even towards a dead client, so it is not used. `HH:MM:SS`, prefixed by the date (`YYYY-MM-DD HH:MM:SS`) when it falls on another day than the start: an "In corso" row whose tunnel ZPA only re-authenticated (same SessionID, new `TimestampAuthentication`, no DISCONNECTED) keeps the records up to the re-authentication, often the next day. |
| `End Reason` | `disconnect`; `disconnect (idle N min)` when nothing was received for at least one heartbeat before the end; `timeout (idle N min)` when nothing was received for 10+ minutes, i.e. the broker closed a dead tunnel (dead-peer timeout, ~16 min) and `Session End` overstates the real activity; `attempts`; `in corso`. |
| `Parallel To` | Track IDs of the same user's rows overlapping in time. |
| `Stale Tunnel` | `yes` on a timed-out row that overlaps a row started **after** its last activity: the old tunnel was waiting for the timeout while the user already worked on the new one (typical after a network change, e.g. home to office). Also `yes` on a timed-out row that overlaps a row of the **same Device** still receiving data after its last activity: the new tunnel came up a few minutes before the old one went quiet (activity is only seen at the 4-minute heartbeats, and network flapping opens tunnels on both sides). Two overlapping rows that both keep receiving data until their ends, or rows of two different devices, are **not** stale: that is a real concurrent access and is left visible. |
| `Via PSE` | `yes` when the row's Private Service Edge leg was seen: ZPA logs it as a parallel SessionID with the Service Edge version (e.g. `26.x`), dropped by `max_client_version` but used here as a "reached through the PSE" marker. |
| `Probe Public IP` | For PSE rows (whose `PublicIP` is the client's LAN address, so no public IP and no City): the egress Public IP of the sub-5 s probe that precedes the session on the same Private IP. Its City/Country fill the row's empty `City`/`Country`. |

A stale row ends at its `Last Activity` instead of the logged DISCONNECTED
(`trim_stale_end = true` in `[general]`, the default): the overlap with the
newer row disappears and the duration reflects real activity. The JSON keeps
the logged value in `logged_end`. Set `trim_stale_end = false` to show the
end exactly as ZPA logged it.

### Stage 3: Field rendering

A consolidated row can span multiple network paths. Four IP columns separate
the picture:

| Column | Definition |
|---|---|
| `Main Public IP` | the **public-class** IP (RFC1918 / link-local / loopback / CGNAT excluded) with the **largest cumulative effective duration** across the merged segments. Empty if no segment in the chain has a public-class IP. |
| `Other Public IPs` | comma-separated, the remaining public-class IPs ranked by descending duration. |
| `Main Private IP` | the `PrivateIP` with the largest cumulative effective duration. |
| `Other Private IPs` | comma-separated, the remaining `PrivateIP`s ranked by descending duration. |

**Effective duration per segment**: each segment's end is truncated at the
start of the next segment in the chain. A 15-minute overlap between an old
tunnel and a new one is attributed entirely to the new tunnel, because in
practice the user already moved over.

**Bytes Rx/Tx**: summed across all merged segments. ZPA reports byte counters
per `SessionID` (resetting on rotation), so summing gives the true total
traffic for the consolidated session.

**City / Country**: geolocation that ZPA attached to `Main Public IP`. When
the chain has no public-class IP (typical of "user worked entirely through
Private Service Edge"), the fallback uses the City/Country of the longest
segment, which is often empty for purely internal traffic.

**Session End / Duration**: the consolidated row's end is the maximum
`TimestampUnAuthentication` across merged segments (open `In corso` segments
make the consolidated row `In corso`). Duration is `end - start`.

**SessionID list (JSON only)**: the JSON report includes a `session_ids` array
per row containing every raw `SessionID` that contributed to that row, for
SIEM/audit traceability. Excel and CSV stay compact.

### Anonymized examples

Examples use:

- usernames `alice@example.com`, `bob@example.com`
- hostname `WORKSTATION-01`
- public IPs from `203.0.113.0/24` (TEST-NET-3, RFC 5737)
- private IPs from `10.0.0.0/8` (RFC 1918)

#### Example A: SessionID rotation (Same uplink)

Two raw candidate sessions for the same user, same Trusted Network:

```
SID-A1: 09:00:00 -> 09:30:15   pub 203.0.113.10   priv 10.20.30.40   Trusted
SID-A2: 09:30:18 -> 11:45:00   pub 203.0.113.10   priv 10.20.30.40   Trusted
```

Gap = 3s, same `PublicIP`, same Trusted. **Merge** under "Same uplink".

Consolidated row:

```
09:00:00 -> 11:45:00   Main Public IP=203.0.113.10   Main Private IP=10.20.30.40
                       Other Public IPs=(empty)       Other Private IPs=(empty)
                       Bytes summed across both segments
                       session_ids=[SID-A1, SID-A2]
```

#### Example B: Public ↔ Private Service Edge transition (Same client interface)

```
SID-B1: 14:00:00 -> 14:30:00   pub 203.0.113.10   priv 10.20.30.40   Trusted
SID-B2: 14:30:15 -> 16:00:00   pub 10.20.30.40    priv 10.20.30.40   Trusted
```

Gap = 15s. `PublicIP` changes; in SID-B2 it equals `PrivateIP`, indicating
a Private Service Edge path with no NAT. `PrivateIP` is identical (same
client NIC). **Merge** under "Same client interface".

Consolidated row:

```
14:00:00 -> 16:00:00   Main Public IP=203.0.113.10   (only public-class one)
                       Other Public IPs=(empty)       (RFC1918 from SID-B2 is excluded)
                       Main Private IP=10.20.30.40   Other Private IPs=(empty)
                       session_ids=[SID-B1, SID-B2]
```

The RFC1918 value `10.20.30.40` that ZPA emitted in `PublicIP` is not shown
in any Public column; that information is already represented by the
Private columns.

#### Example C: ZPA tunnel switchover (Temporal overlap)

```
SID-C1: 13:00:00 -> 14:11:23   pub 203.0.113.10   priv 10.20.30.40   Trusted
SID-C2: 13:55:06 -> 14:10:06   pub 203.0.113.20   priv 10.20.30.50   Trusted
```

SID-C2 starts at 13:55:06, before SID-C1 ends at 14:11:23 (overlap of 16
minutes). Both `PublicIP` and `PrivateIP` differ between the two segments,
but Trusted is the same. **Merge** under "Temporal overlap": ZPA logged the
old DISCONNECT 16 minutes after the user already switched networks.

Consolidated row:

```
13:00:00 -> 14:11:23   Main Public IP=203.0.113.10    (longer effective duration)
                       Other Public IPs=203.0.113.20
                       Main Private IP=10.20.30.40    Other Private IPs=10.20.30.50
                       session_ids=[SID-C1, SID-C2]
```

The effective duration of SID-C1 is computed as `13:55:06 - 13:00:00`
(truncated at SID-C2's start), so SID-C1's `203.0.113.10` accumulates ~55
minutes while SID-C2's `203.0.113.20` accumulates ~15 minutes; the former
wins as Main.

#### Example D: No merge (Trusted Network changes)

```
SID-D1: 17:00:00 -> 17:45:00   pub 203.0.113.10    priv 10.20.30.40   Trusted
SID-D2: 19:00:00 -> 22:00:00   pub 198.51.100.50   priv 192.168.1.5   (empty)
```

Gap is 1h15m (>> 60s) and `TrustedNetworksNames` differs (the user moved
from corporate network to a home network). Two separate rows in the report,
regardless of any IP commonality.

#### Example D2: Parallel tunnel without Trusted Network (Same uplink)

```
SID-D3: 10:16:05 -> 16:47:45   pub 203.0.113.44   priv 10.20.30.68   Trusted   LT-0001
SID-D4: 10:16:25 -> 15:38:30   pub 203.0.113.44   priv 10.20.30.68   (empty)   LT-0001
```

The device keeps a second tunnel up from the same network, and only the
first one carries `TrustedNetworksNames`. Before the `same_uplink` rule the
different Trusted Network split them into two rows overlapping for five
hours; now Device, Public IP and Private IP all match, so they are **one
row** with `Trusted Network = Trusted`. On a field day this took a user from
7 rows to 2. Example D still gives two rows: the IPs differ there.

#### Example E: Pure Private Service Edge work (no public-class IP)

```
SID-E1: 09:00:00 -> 13:00:00   pub 10.20.30.40   priv 10.20.30.40   Trusted
SID-E2: 13:00:30 -> 18:00:00   pub 10.20.30.40   priv 10.20.30.40   Trusted
```

Gap = 30s, same `PublicIP` (RFC1918, but the value matches), same `PrivateIP`,
same Trusted. **Merge** under "Same uplink".

Consolidated row:

```
09:00:00 -> 18:00:00   Main Public IP=(empty)        Other Public IPs=(empty)
                       Main Private IP=10.20.30.40   Other Private IPs=(empty)
                       City=(empty)  Country=(empty)
                       session_ids=[SID-E1, SID-E2]
```

The user worked entirely through a Private Service Edge with no NAT, so
no public-class IP exists. The Public IP columns stay empty, the activity
is documented through the Private IP. `City`/`Country` are typically empty
because ZPA's geolocation only resolves public IPs.

#### Example G: Two parallel tunnels still open (Open track)

```
SID-G1: 13:22:33 -> (open)   pub 203.0.113.10   priv 192.168.0.54   untrusted
SID-G2: 13:22:33 -> (open)   pub 203.0.113.10   priv 192.168.0.54   untrusted
```

Both started in the same second and neither has a DISCONNECTED when the
report runs. Same device, uplink and Trusted Network: **one row**, `In corso`,
`Sessions = 2`, bytes summed. A third open SessionID from another network or
device would stay a separate row (`chain_in_progress`).

#### Example H: Connection attempts (Attempt burst)

```
SID-H1..H224: 03:45 -> 09:50   one every ~60 s, 5-30 s each, 2 records, ~24 KB Rx
SID-H225:     14:11 -> 21:21   heartbeats, 18.9 MB Rx
```

Before: one row per attempt that outlived the 5 s probe filter (75 rows for
that day). After: `03:45 -> 10:08  Attempts = 223` plus the real session.

#### Example I: Network change (Stale Tunnel)

```
SID-I1: 13:46 -> 15:00   home 203.0.113.10 / 192.168.1.20    untrusted   last Rx 14:46
SID-I2: 14:47 -> 18:14   LAN  10.20.30.40                     Trusted
```

Different Trusted Network: two rows (correct, the location changed). The
overlap 14:47-15:00 is not real activity: SID-I1 received nothing after
14:46 and was closed by the broker 14 minutes later. Row I1 gets
`End Reason = timeout (idle 14 min)`, `Stale Tunnel = yes`,
`Parallel To = SID-I2`, and with the default `trim_stale_end = true` it ends
at 14:46 (`logged_end` 15:00 in the JSON).

#### Example J: Flapping between office LAN and a phone hotspot (Earlier track)

```
SID-J1: 08:09 -> 16:06   LAN     10.20.30.40                      Trusted     last Rx 15:53
SID-J2: 15:53 -> 15:54   hotspot 203.0.113.10 / 192.168.43.20     untrusted
SID-J3: 15:53 -> 16:10   LAN     10.20.30.40                      Trusted     last Rx 15:57
SID-J4: 15:54 -> 16:20   hotspot 203.0.113.10 / 192.168.43.20     untrusted   active to the end
```

Same laptop. At 15:53 it joins a phone hotspot while still on the office
LAN, flaps between the two for a few minutes and then works on the hotspot.
Comparing each SessionID only with the newest track gave four rows, one per
switch, with the office apparently still in use until 16:10. Now SID-J3
joins SID-J1 (`earlier_track`, same Private IP) and SID-J4 joins SID-J2:
**two rows**, one per network. The office row timed out and the hotspot row
kept receiving after its last activity, so it is `Stale Tunnel = yes` and
with `trim_stale_end` ends at 15:57 (the hotspot row started at 15:53, before
that, so the "started after" condition alone would miss it). On a field day
this took the user from 6 rows to 2; on a full day of 3,000 users, 43 rows
fewer.

#### Example F: Mixed-egress workday (multiple uplinks consolidated)

A user moves between buildings during the day. Pre-merge candidate sessions:

```
SID-F1: 08:30 -> 13:55   pub 203.0.113.10   priv 10.20.30.40   Trusted
SID-F2: 13:55 -> 14:10   pub 203.0.113.11   priv 10.20.50.98   Trusted   (15 min)
SID-F3: 14:10 -> 15:21   pub 10.20.50.98    priv 10.20.50.98   Trusted   (no NAT)
SID-F4: 15:21 -> 17:24   pub 10.20.30.40    priv 10.20.30.40   Trusted   (no NAT)
SID-F5: 17:27 -> 17:45   pub 203.0.113.12   priv 10.20.70.233  Trusted   (small overlap)
```

All are within Trusted. Each consecutive pair satisfies one of the three
merge reasons (same Public, same Private, or overlap). Result: **all five
collapse into one consolidated row**.

```
08:30:00 -> 17:45:00
Main Public IP    : 203.0.113.10                  (~5h21m effective)
Other Public IPs  : 203.0.113.12, 203.0.113.11    (~18m + ~15m)
Main Private IP   : 10.20.30.40                   (~7h25m, sums of F1+F4)
Other Private IPs : 10.20.50.98, 10.20.70.233
City              : (city of 203.0.113.10)
session_ids       : [SID-F1, SID-F2, SID-F3, SID-F4, SID-F5]
```

The two RFC1918 values that appeared in `PublicIP` (`10.20.50.98` and
`10.20.30.40` from SID-F3/F4) are excluded from the Public columns and
merged with the Private side.

### Report fields

The Excel and CSV reports have 27 columns. The original 17, unchanged and in
the same order:

`Username`, `Date`, `Session Start`, `Session End`, `Duration`,
`Main Public IP`, `Other Public IPs`, `Main Private IP`, `Other Private IPs`,
`City`, `Country`, `Device`, `Platform`, `Client Version`, `Trusted Network`,
`Bytes Rx`, `Bytes Tx`,

followed by the reading aids (see Stage 2b): `End Date`, `Track ID`,
`Sessions`, `Attempts`, `Last Activity`, `End Reason`, `Parallel To`,
`Stale Tunnel`, `Via PSE`, `Probe Public IP`.

The JSON report has the same fields (lowercase / underscore naming; booleans
for `stale_tunnel` and `via_pse`, a list for `parallel_to`) plus
`session_ids` (array of raw SessionIDs that contributed to the row) and, only
when `trim_stale_end` shortened the row, `logged_end`.

With [site enrichment](#-site-enrichment) on, the `.sites.xlsx` and
`.sites.csv` files add six columns after these: `Site`, `Site Type`,
`Site City`, `Site Region`, `Site Match`, `Other Sites` (the first, third and
fourth headed with the catalog's column names). The JSON report (one per day)
then carries them for every row (JSON: `site`, `site_type`, `site_city`, `site_region`, `site_match`,
`other_sites` as a list, plus `site_candidates`, the list of names behind an
ambiguous `site`).

## 📦 Distribution

Build a distributable zip with vendored dependencies:

```bash
bash build-dist.sh
```

This creates a self-contained zip that can be installed on air-gapped servers with no internet access. The build script downloads all Python wheels for RHEL x86_64 (Python 3.9+).

The zip contains `src/`, `config/`, `install.sh`, `requirements.txt`, this
README and `samples/network-sites.example.csv` (synthetic). When a
`sites-profile.ini` exists in the repository folder (customer column mapping,
never committed) it is added too, and the installer proposes its values.

## 🔧 Troubleshooting

| Issue | Check | Solution |
|-------|-------|---------|
| Anything looks off | `sudo zpa-siem-ctl selftest` | Single command that exercises the whole pipeline — start here |
| Dashboard won't start | `journalctl -u zpa-dashboard -n 30` | Check Python errors in log |
| No logs arriving | `ss -tlnp \| grep 514` | Verify rsyslog is listening |
| No logs arriving | `sudo zpa-siem-ctl ingest` | rsyslog, listener, connected senders, age of the last record |
| Empty reports | `sudo zpa-siem-ctl stats --date YYYY-MM-DD` | Records per hour; GAP marks hours with no data |
| A report row looks wrong | Dashboard **Trace** button, or `sudo zpa-siem-ctl explain --user U --date D` | Shows the SessionIDs behind the row and why they were merged or dropped |
| Need the raw evidence | `sudo zpa-siem-ctl rawlog --user U --date D --out FILE --preserve DIR` | Do it before `zpa-siem-ctl logfiles` shows the day as expiring |
| Drawer says "raw logs no longer available" | `sudo zpa-siem-ctl logfiles` | The day is older than the raw log retention (`raw_retention_days`, default 30; see [Raw log retention](#raw-log-retention)) |
| Report not generated | `tail -100 /var/log/zpa-siem/app.log` or `journalctl -u zpa-report.service --since yesterday` | Check for errors, then `zpa-siem-ctl regen YYYY-MM-DD` |
| Missing days | `sudo zpa-siem-ctl health` | Shows gaps, then `zpa-siem-ctl regen --all` |
| Wrong timezone in reports | `cat /opt/zpa-siem/config.ini` | Update timezone, regenerate |
| VM noise in reports | Config: `max_client_version` | Set to expected max major (e.g., `10`) |
| Share upload fails | `sudo zpa-siem-ctl test-share` | Read the printed `scp`/`smbclient` error message (also logged to `/var/log/zpa-siem/app.log` with `event=upload_failed`) |
| `sshpass: command not found` | SCP password mode without sshpass | `sudo dnf install epel-release && sudo dnf install sshpass`, or re-run `install.sh --configure` |
| On-demand button disabled / "Paused" | Time past `[dashboard] on_demand_cutoff` (default `23:45`) or `enable_on_demand = false` | Wait for the midnight report, or change the cutoff/flag in `config.ini` |
| On-demand "already in progress" | Another generation holds the lock | Wait for the in-flight run (or the scheduled job) to finish, then reload |
| Site columns empty, `catalog_unavailable` | `sudo zpa-siem-ctl sites status` | No catalog yet or it no longer parses: `sites fetch`, or `sites validate <sites_dir>/current.csv` after a mapping change |
| Catalog update rejected | Dashboard **Sites** page or `sites status` | The reason is recorded (`missing_column`, `too_few_sites`, `sites_dropped`...); the previous catalog is still used |
| Fetch fails with `host_key_mismatch` / `host_key_changed` | `sudo zpa-siem-ctl sites test-connection` | The SFTP server key is not the pinned one: confirm the new fingerprint with its owner, then `install.sh --configure` |
| Fetch fails with `auth_failed` | Same | Wrong password, or the public key is not authorized on the SFTP server |
| Fetch fails with `remote_permission` / `remote_not_found` | Same | Logged in, but the file is not readable by that user or not at `sftp_remote_path` |
| A row has the wrong site | `sudo zpa-siem-ctl sites lookup IP --trusted NAME` | Shows the winning network; check `sites quality` for the catalog entry |
| No "Excel + sites" download for a day | `sudo zpa-siem-ctl sites options` | Enrichment is off, or the day was generated before it was switched on: switch it on, then `zpa-siem-ctl regen DAY` |
| The share still gets the standard report | Dashboard **Sites** page, Report options | `share_report` is `standard` (the default), or enrichment is off; the change applies from the next nightly run |
| Report options ignored after editing config.ini | `sudo zpa-siem-ctl sites options` | A choice made on the dashboard (stored in `options.json`) wins over config.ini; `sites options --reset` restores the config.ini values |
| Not sure which command | `zpa-siem-ctl help` | Every command with its options |

### Debug a report manually

```bash
# Check what's in the active log
wc -l /var/log/zpa/zpa.log

# Check for missing reports
sudo zpa-siem-ctl health

# Generate with verbose output
sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py --log-file /var/log/zpa/zpa.log

# Explain one user's rows, or look at the raw records behind them
sudo zpa-siem-ctl explain --user m.rossi@example.com --date 2026-10-16
sudo zpa-siem-ctl rawlog --user m.rossi@example.com --date 2026-10-16 --records
```

See [Debugging and verifying the aggregation](#-debugging-and-verifying-the-aggregation)
for the full set of debug commands and the dashboard log trace.

## 🤝 Contributing

Contributions are welcome. Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request with a clear description

## 📄 License

MIT — see [LICENSE](LICENSE) for details.
