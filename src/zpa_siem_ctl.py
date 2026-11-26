#!/usr/bin/env python3
"""ZPA Status Mini-SIEM — management CLI.

Commands:
    health        Check for missing reports vs available log files
    regen         Regenerate the report for a specific date (no auto-upload)
    test-share    Upload a file to the configured share to validate connectivity
    selftest      End-to-end production smoke test (no side effects)
    sites         Network catalog for site enrichment (see site_cli.py)
    help          Every command with its options (`help COMMAND` for details)

Debug / forensics (read-only on the raw logs, see debug_tools.py):
    rawlog        Raw ZPA records of a user or SessionID in a time window
    explain       Show how a user's report rows are built from raw SessionIDs
    stats         Per-day volumes, hourly histogram and ingestion gaps
    ingest        Live syslog reception check (rsyslog, listener, freshness)
    logfiles      Raw log inventory with expected deletion date

Usage:
    zpa-siem-ctl help [COMMAND [SUBCOMMAND]]
    zpa-siem-ctl health [--days N]
    zpa-siem-ctl regen YYYY-MM-DD
    zpa-siem-ctl regen --all [--force]
    zpa-siem-ctl test-share [--file PATH]
    zpa-siem-ctl selftest [--date YYYY-MM-DD] [--skip-share]
    zpa-siem-ctl rawlog --user USER (--date D | --from "D HH:MM" [--to "D HH:MM"])
                        [--session-id SID] [--records] [--raw] [--out FILE] [--preserve DIR]
    zpa-siem-ctl explain --user USER --date YYYY-MM-DD [--json] [--xlsx FILE]
    zpa-siem-ctl stats --date YYYY-MM-DD [--top N]
    zpa-siem-ctl ingest [--max-age MIN] [--sample SEC]
    zpa-siem-ctl logfiles [--warn-days N]
    zpa-siem-ctl sites fetch [--dry-run] [--no-retry] [--wait SECONDS]
    zpa-siem-ctl sites import FILE | validate FILE [--json] | status [--json]
    zpa-siem-ctl sites lookup IP [--trusted NAME] | quality [--category C] [--json]
    zpa-siem-ctl sites history | rollback VERSION | test-connection
    zpa-siem-ctl sites options [--enrich on|off] [--share standard|sites] [--reset] [--json]
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
from datetime import datetime, timedelta

from config import Config
from app_logger import setup_logging, get_logger
from site_enrichment import SITES_SUFFIX, site_names_of_json_row

log = get_logger(__name__)


def find_log_dates(log_dir: str) -> set[str]:
    """Scan log_dir and return the set of YYYY-MM-DD data dates covered by rotated logs.

    Each rotated file zpa.log-YYYYMMDD primarily contains data from the
    day BEFORE the rotation date (~03:00 → 23:59).  We only claim that
    primary date — the early morning hours (00:00 → ~03:00) are a small
    supplement covered by the previous file.  This avoids false positives
    where a date appears "covered" but only has a few hours of data
    from a single file.
    """
    date_re = re.compile(r"zpa\.log-(\d{8})(\.gz)?$")
    dates = set()
    for path in glob.glob(os.path.join(log_dir, "zpa.log-*")):
        m = date_re.search(os.path.basename(path))
        if not m:
            continue
        rotation_date = datetime.strptime(m.group(1), "%Y%m%d")
        # Primary data date: the day before rotation
        dates.add((rotation_date - timedelta(days=1)).strftime("%Y-%m-%d"))
    return dates


def find_reports(output_dir: str) -> set[str]:
    """Return set of YYYY-MM-DD dates that have a generated report."""
    date_re = re.compile(r"(\d{4}-\d{2}-\d{2})")
    dates = set()
    if not os.path.isdir(output_dir):
        return dates
    for fname in os.listdir(output_dir):
        if not fname.endswith(".xlsx"):
            continue
        m = date_re.search(fname)
        if m:
            dates.add(m.group(1))
    return dates


def cmd_health(args, config: Config) -> int:
    """Check for gaps: days with logs but no report."""
    log_dir = args.log_dir or config.log_dir
    output_dir = args.output_dir or config.output_dir
    days = args.days

    sites_ok = True
    if config.sites_enabled:
        import site_cli
        sites_ok, lines = site_cli.health_lines(config)
        for line in lines:
            print(line)
        print()
    rc = _health_reports(log_dir, output_dir, days)
    return rc if rc else (0 if sites_ok else 1)


def _health_reports(log_dir: str, output_dir: str, days) -> int:
    log_dates = find_log_dates(log_dir)
    reports = find_reports(output_dir)

    if not log_dates:
        print("No rotated log files found in", log_dir)
        return 0

    # Don't check today (report not due yet)
    today = datetime.now().strftime("%Y-%m-%d")
    log_dates.discard(today)

    all_dates = sorted(log_dates)

    # Limit to last N days if requested
    if days:
        cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        all_dates = [d for d in all_dates if d >= cutoff]

    if not all_dates:
        print("No log files in the requested range.")
        return 0

    print(f"Checking {len(all_dates)} days ({all_dates[0]} to {all_dates[-1]})")
    print(f"  Log directory:    {log_dir}")
    print(f"  Report directory: {output_dir}")
    print()

    missing = []
    ok_count = 0
    for date in all_dates:
        if date in reports:
            ok_count += 1
        else:
            missing.append(date)

    if not missing:
        print(f"All {ok_count} days have reports. No gaps found.")
        return 0

    print(f"OK: {ok_count} days with reports")
    print(f"MISSING: {len(missing)} days with logs but no report:\n")
    for date in missing:
        print(f"  {date}")

    print(f"\nTo regenerate, run:")
    if len(missing) == 1:
        print(f"  zpa-siem-ctl regen {missing[0]}")
    else:
        print(f"  zpa-siem-ctl regen {missing[0]}   # one at a time")
        print(f"  zpa-siem-ctl regen --all             # all missing days")

    return 1


def cmd_regen(args, config: Config) -> int:
    """Regenerate report(s) for specific date(s)."""
    log_dir = args.log_dir or config.log_dir
    output_dir = args.output_dir or config.output_dir

    # Determine which dates to regenerate
    if args.all_missing:
        log_dates = find_log_dates(log_dir)
        today = datetime.now().strftime("%Y-%m-%d")
        log_dates.discard(today)
        if args.force:
            dates = sorted(log_dates)
            if not dates:
                print("No log dates available to regenerate.")
                return 0
            print(f"Regenerating {len(dates)} reports (--force: including existing)...")
        else:
            reports = find_reports(output_dir)
            dates = sorted(d for d in log_dates if d not in reports)
            if not dates:
                print("No missing reports to regenerate. Use --force to rebuild existing reports.")
                return 0
            print(f"Regenerating {len(dates)} missing reports...")
    elif args.date:
        dates = [args.date]
    else:
        print("ERROR: specify a date (YYYY-MM-DD) or --all", file=sys.stderr)
        return 1

    # Find the report_generator.py script (same directory as this script)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    generator = os.path.join(script_dir, "report_generator.py")
    if not os.path.exists(generator):
        print(f"ERROR: report_generator.py not found at {generator}", file=sys.stderr)
        return 1

    python = sys.executable
    failures = 0

    for date in dates:
        print(f"\n  {date}: regenerating...")

        # Use --date to let report_generator find all relevant log files.
        # Always pass --no-upload: regen should never auto-push to the share —
        # use `zpa-siem-ctl test-share` (or a manual upload) to send a file.
        cmd = [
            python, generator,
            "--date", date,
            "--log-dir", log_dir,
            "--output-dir", output_dir,
            "--no-upload",
        ]
        if args.config:
            cmd += ["--config", args.config]

        result = subprocess.run(cmd, capture_output=True, text=True)

        if result.returncode == 0:
            for line in result.stdout.strip().splitlines():
                print(f"    {line}")
            print(f"  {date}: OK")
        else:
            print(f"  {date}: FAILED (exit {result.returncode})")
            for line in (result.stderr or result.stdout).strip().splitlines():
                print(f"    {line}")
            failures += 1

    print()
    total = len(dates)
    ok = total - failures
    if failures:
        print(f"Done: {ok}/{total} reports generated ({failures} failed)")
        return 1
    print(f"Done: {ok}/{total} reports generated successfully.")
    if config.share_enabled:
        print("Note: share upload was skipped. Run `zpa-siem-ctl test-share` to verify upload.")
    return 0


def cmd_test_share(args, config: Config) -> int:
    """Upload a file to the configured share to verify connectivity.

    File selection priority:
      1. --file PATH (any file)
      2. Newest report in output_dir matching share_format (xlsx/csv)
      3. Auto-generated temp file with a timestamp marker
    """
    if not config.share_enabled:
        print("Share upload is disabled in config.ini.", file=sys.stderr)
        print("Enable it with: install.sh --configure", file=sys.stderr)
        return 1

    # Print resolved configuration so the user sees what's being tested
    print(f"Method: {config.share_method}")
    if config.share_method == "smb":
        print(f"  Share:    {config.smb_share}")
        print(f"  Username: {config.smb_username or '(none)'}")
        print(f"  Domain:   {config.smb_domain or '(none)'}")
    elif config.share_method == "scp":
        port = config.scp_port or "22"
        user_prefix = f"{config.scp_username}@" if config.scp_username else ""
        print(f"  Host:     {user_prefix}{config.scp_host}:{port}")
        print(f"  Path:     {config.scp_path}")
        if config.scp_password:
            print(f"  Auth:     password (sshpass)")
        else:
            print(f"  Auth:     SSH key")
    print(f"  Format:   {config.share_format}")
    print()

    # Pick a file to upload
    cleanup = None
    if args.file:
        if not os.path.exists(args.file):
            print(f"ERROR: file not found: {args.file}", file=sys.stderr)
            return 1
        upload_path = args.file
        source = "user-provided"
    else:
        output_dir = args.output_dir or config.output_dir
        ext = ".csv" if config.share_format == "csv" else ".xlsx"
        # Same variant the nightly upload sends (standard or with sites).
        import site_options
        with_sites = site_options.share_variant(config) == "sites"
        candidates = sorted(
            (p for p in glob.glob(os.path.join(output_dir, f"*{ext}"))
             if p.endswith(SITES_SUFFIX + ext) == with_sites),
            key=os.path.getmtime,
            reverse=True,
        )
        if candidates:
            upload_path = candidates[0]
            source = f"newest {ext} in {output_dir}"
        else:
            # No real reports — generate a small marker file
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=f"-zpa-siem-test-{ts}.txt", delete=False
            )
            tmp.write(f"ZPA Status Mini-SIEM share connectivity test\nTimestamp: {ts}\n")
            tmp.close()
            upload_path = tmp.name
            cleanup = tmp.name
            source = "auto-generated test file"

    print(f"Uploading: {os.path.basename(upload_path)} ({source})")

    # Import lazily so help/-h works without the dependency tree
    from share_upload import upload_report, delete_remote
    success, msg = upload_report(upload_path, config)

    if cleanup:
        try:
            os.unlink(cleanup)
        except OSError:
            pass
        # Also try to remove the auto-generated marker from the remote share
        if success:
            removed, rmsg = delete_remote(os.path.basename(upload_path), config)
            if removed:
                print(f"Remote cleanup: {rmsg}")
            else:
                print(f"Remote cleanup skipped: {rmsg}", file=sys.stderr)

    if success:
        print(f"OK: {msg}")
        return 0
    print(f"FAILED: {msg}", file=sys.stderr)
    return 1


def cmd_reindex(args, config: Config) -> int:
    """Generate the dashboard `{date}.summary.json` sidecar for existing reports.

    The dashboard reads sidecars to render the index and to pre-filter username
    searches without loading the full report JSON. This command catches up the
    sidecars for reports produced before sidecar generation was wired in.
    Idempotent — existing sidecars are kept unless --force is passed.
    """
    import report_generator  # lazy: pulls in openpyxl, only needed here
    output_dir = args.output_dir or config.output_dir
    if not os.path.isdir(output_dir):
        print(f"ERROR: output dir not found: {output_dir}", file=sys.stderr)
        return 1

    date_re = re.compile(r"(\d{4}-\d{2}-\d{2})")
    files = sorted(os.listdir(output_dir))
    targets = []
    for fname in files:
        if not fname.endswith(".json") or fname.endswith(".summary.json"):
            continue
        m = date_re.search(fname)
        if not m:
            continue
        targets.append((m.group(1), fname))

    if not targets:
        print(f"No reports found in {output_dir}")
        return 0

    done, skipped, errors = 0, 0, 0
    for d, fname in targets:
        sidecar_name = fname[:-len(".json")] + ".summary.json"
        sidecar_path = os.path.join(output_dir, sidecar_name)
        if os.path.exists(sidecar_path) and not args.force:
            skipped += 1
            continue
        try:
            with open(os.path.join(output_dir, fname), encoding="utf-8") as f:
                data = json.load(f)
            sessions = data.get("sessions", [])
            site_names = None
            if sessions and "site_match" in sessions[0]:
                site_names = [n for s in sessions for n in site_names_of_json_row(s)]
            base = fname[:-len(".json")]
            summary = report_generator.build_summary(
                d, len(sessions),
                os.path.exists(os.path.join(output_dir, base + ".csv")),
                os.path.exists(os.path.join(output_dir, base + ".xlsx")),
                (s.get("username", "") for s in sessions), site_names,
                data.get("generated_at", datetime.now().strftime("%Y-%m-%dT%H:%M:%S")),
                os.path.exists(os.path.join(output_dir, base + SITES_SUFFIX + ".csv")),
                os.path.exists(os.path.join(output_dir, base + SITES_SUFFIX + ".xlsx")),
            )
            with open(sidecar_path, "w", encoding="utf-8") as f:
                json.dump(summary, f, ensure_ascii=False)
            print(f"  {d}: wrote {sidecar_name} ({len(summary['usernames'])} usernames)")
            done += 1
        except (json.JSONDecodeError, OSError) as exc:
            print(f"  {d}: ERROR — {exc}", file=sys.stderr)
            errors += 1

    print(f"\nReindex done: {done} generated, {skipped} skipped, {errors} errors")
    return 1 if errors else 0


def cmd_selftest(args, config: Config) -> int:
    """Production smoke test — verifies the whole pipeline without leaving artifacts.

    Steps:
      1. Config readable and required sections present
      2. App log directory writable (write + read back a marker line)
      3. Syslog source directory readable + at least one zpa.log* present
      4. Dry-run report generation on yesterday (or --date): parse + build sessions
         without writing any output file or attempting an upload
      5. Site enrichment (if enabled): config, current catalog age, SFTP
         connection (skippable with --skip-sites); the catalog is not changed
      6. Share connectivity (if enabled): upload a tiny marker file and remove it
         from the remote share (best-effort cleanup)

    Exit code 0 = all checks passed. Non-zero = at least one check failed.
    """
    failures: list[str] = []

    def step(name: str, ok: bool, detail: str = ""):
        marker = "OK  " if ok else "FAIL"
        print(f"  [{marker}] {name}{(' — ' + detail) if detail else ''}")
        if not ok:
            failures.append(name)

    print("ZPA Status Mini-SIEM — selftest")
    print(f"  Config: {config.path}")
    print()

    # 1. Config sanity
    print("Config:")
    try:
        _ = config.log_dir
        _ = config.output_dir
        _ = config.timezone_name
        step("config readable", True, f"timezone={config.timezone_name}")
    except Exception as exc:
        step("config readable", False, str(exc))

    # 2. App log writability
    print("\nApp log:")
    log_path = os.path.join(config.app_log_dir, config.app_log_file)
    marker = f"selftest marker {datetime.now().strftime('%Y%m%dT%H%M%S')}"
    try:
        os.makedirs(config.app_log_dir, exist_ok=True)
        log.info("selftest: %s", marker)
        for h in log.parent.handlers:
            try:
                h.flush()
            except Exception:
                pass
        with open(log_path, "r", encoding="utf-8") as f:
            tail = f.read()[-4096:]
        step(
            f"writable {log_path}",
            marker in tail,
            "marker round-trip OK" if marker in tail else "marker not found in tail",
        )
    except OSError as exc:
        step(f"writable {log_path}", False, str(exc))

    # 3. Syslog source
    print("\nLog source:")
    log_dir = config.log_dir
    if not os.path.isdir(log_dir):
        step(f"directory {log_dir}", False, "missing")
    else:
        files = sorted(glob.glob(os.path.join(log_dir, "zpa.log*")))
        readable = [p for p in files if os.access(p, os.R_OK)]
        step(
            f"directory {log_dir}",
            bool(readable),
            f"{len(readable)}/{len(files)} files readable"
            if files else "no zpa.log* files present (no ZPA traffic yet?)",
        )

    # 4. Dry-run report generation (no files written, no upload)
    print("\nReport pipeline (dry-run):")
    target_date = args.date or (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    script_dir = os.path.dirname(os.path.abspath(__file__))
    generator = os.path.join(script_dir, "report_generator.py")
    if not os.path.exists(generator):
        step("dry-run report", False, f"generator not found: {generator}")
    else:
        cmd = [
            sys.executable, generator,
            "--date", target_date,
            "--dry-run",
            "--log-dir", log_dir,
            "--output-dir", config.output_dir,
        ]
        if args.config:
            cmd += ["--config", args.config]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        ok = result.returncode == 0
        # Show a few key lines from stdout
        for line in (result.stdout or "").strip().splitlines()[-6:]:
            print(f"      {line}")
        if not ok:
            for line in (result.stderr or "").strip().splitlines()[-6:]:
                print(f"      {line}", file=sys.stderr)
        step(f"dry-run report for {target_date}", ok,
             f"exit={result.returncode}")

    # 5. Site enrichment (never changes the current catalog)
    print("\nSite enrichment:")
    if not config.sites_enabled:
        print("  [SKIP] site enrichment disabled in config")
    else:
        import site_catalog
        import site_fetch
        errors = config.sites_config_errors()
        step("sites.settings", not errors, "; ".join(errors) or "values valid")
        if args.skip_sites:
            print("  [SKIP] --skip-sites flag set")
        else:
            catalog, err = site_catalog.load_current(config)
            stale = site_fetch.staleness(config)
            if catalog is None:
                step("sites.catalog", False, f"current catalog unavailable ({err})")
            else:
                step("sites.catalog", stale["state"] == "ok",
                     f"{catalog.counts['sites']} sites, age {stale['age_days']:.1f} d "
                     f"(max {config.sites_max_age_days})")
            last = stale["last_attempt"]
            if last and last.get("outcome") in ("rejected", "failed"):
                step("sites.last_update", False,
                     f"{last['outcome']} {last.get('reason', '')} at {last.get('at', '?')}")
            if not config.sites_sftp_host:
                print("  [SKIP] sites.connection: no SFTP source configured (import-only)")
            else:
                try:
                    site_fetch.check_config(config)
                    info = site_fetch.check_connection(config)
                    step("sites.connection", True, f"{info['remote']} ({info['size']} bytes)")
                except site_fetch.FetchError as exc:
                    step("sites.connection", False, f"{exc.reason}: {exc.detail}")

    # 6. Share upload + remote cleanup
    print("\nShare upload:")
    if not config.share_enabled:
        print("  [SKIP] share upload disabled in config")
    elif args.skip_share:
        print("  [SKIP] --skip-share flag set")
    else:
        from share_upload import upload_report, delete_remote
        ts = datetime.now().strftime("%Y%m%dT%H%M%S")
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=f"-zpa-siem-selftest-{ts}.txt", delete=False,
        )
        tmp.write(f"ZPA SIEM selftest {ts}\n")
        tmp.close()
        try:
            uploaded, umsg = upload_report(tmp.name, config)
            step("upload marker", uploaded, umsg)
            if uploaded:
                removed, rmsg = delete_remote(os.path.basename(tmp.name), config)
                # Remote cleanup failure does NOT fail the selftest — it's
                # best-effort. We surface the message so the operator can act.
                if removed:
                    print(f"  [OK  ] remote cleanup — {rmsg}")
                else:
                    print(f"  [WARN] remote cleanup left marker behind — {rmsg}")
                    print(f"         (please remove '{os.path.basename(tmp.name)}' manually)")
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass

    print()
    if failures:
        print(f"SELFTEST FAILED: {len(failures)} check(s) failed:")
        for name in failures:
            print(f"  - {name}")
        log.error("event=selftest_failed checks_failed=%d", len(failures))
        return 1
    print("SELFTEST OK — all checks passed.")
    log.info("event=selftest_ok")
    return 0


# Sections of `zpa-siem-ctl help`; a command missing here lands in "Other".
_HELP_SECTIONS = [
    ("Reports and health", ["health", "regen", "reindex", "test-share", "selftest"]),
    ("Debug and forensics (read-only on the raw logs)",
     ["rawlog", "explain", "stats", "ingest", "logfiles"]),
    ("Site enrichment (network catalog)", ["sites"]),
]

_HELP_FOOTER = """\
Global options (before the command): --config FILE, --log-dir DIR, --output-dir DIR
Exit codes: 0 ok, 1 failed (or problems found), 2 usage error; sites: 3 feature disabled.

Other tools:
  sudo bash install.sh [--configure|--install-cert|--status|--uninstall|--help]
  sudo /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py [--date D] [--dry-run] [--no-upload]
  systemctl status zpa-report.timer zpa-dashboard zpa-sites-fetch.timer
  tail -f /var/log/zpa-siem/app.log
"""


def _subparsers(parser):
    """{name: (help, subparser)} of the parser's subcommands, in definition order."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {a.dest: a.help or "" for a in action._choices_actions}
            return {name: (helps.get(name, ""), p) for name, p in action.choices.items()}
    return {}


def _usage_lines(p) -> list:
    usage = " ".join(p.format_usage().split())[len("usage: "):].replace(" [-h]", "")
    return textwrap.wrap(usage, width=96, initial_indent="  ", subsequent_indent="      ")


def cmd_help(args, parser) -> int:
    """`help`: every command with its usage; `help CMD [SUB]`: full argparse help."""
    path = list(args.topic or [])
    target = parser
    for name in path:
        subs = _subparsers(target)
        if name not in subs:
            print(f"Unknown command: {' '.join(path)}. Run `zpa-siem-ctl help` for the list.",
                  file=sys.stderr)
            return 2
        target = subs[name][1]
    if path:
        target.print_help()
        return 0

    commands = {n: v for n, v in _subparsers(parser).items() if n != "help"}
    print("ZPA Status Mini-SIEM management tool (zpa-siem-ctl)\n")
    listed = set()
    sections = _HELP_SECTIONS + [("Other", [n for n in commands
                                            if n not in {c for _, cs in _HELP_SECTIONS for c in cs}])]
    for title, names in sections:
        names = [n for n in names if n in commands]
        if not names:
            continue
        print(f"{title}:")
        for name in names:
            listed.add(name)
            help_text, p = commands[name]
            subs = _subparsers(p)
            if subs:
                for sub_name, (sub_help, sp) in subs.items():
                    print("\n".join(_usage_lines(sp)))
                    print(f"        {sub_help}")
            else:
                print("\n".join(_usage_lines(p)))
                print(f"        {help_text}")
        print()
    print("Details of one command: zpa-siem-ctl help COMMAND (e.g. help regen, help sites fetch)\n")
    print(_HELP_FOOTER, end="")
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="zpa-siem-ctl",
        description="ZPA Status Mini-SIEM management tool",
        epilog="Run `zpa-siem-ctl help` for every command with its options.",
    )
    parser.add_argument("--config", default=None, help="Path to config.ini")
    parser.add_argument("--log-dir", default=None, help="Override log directory")
    parser.add_argument("--output-dir", default=None, help="Override report output directory")

    sub = parser.add_subparsers(dest="command")

    # health
    health_p = sub.add_parser("health", help="Check for missing reports")
    health_p.add_argument("--days", type=int, default=None, metavar="N",
                          help="Only check the last N days (default: all)")

    # regen
    regen_p = sub.add_parser("regen", help="Regenerate report for a date (does not upload)")
    regen_p.add_argument("date", nargs="?", help="Date to regenerate (YYYY-MM-DD)")
    regen_p.add_argument("--all", dest="all_missing", action="store_true",
                         help="Regenerate all missing reports")
    regen_p.add_argument("--force", action="store_true",
                         help="With --all: rebuild every day with logs, including those that already have a report")

    # test-share
    test_p = sub.add_parser("test-share", help="Upload a file to the configured share to verify connectivity")
    test_p.add_argument("--file", default=None, metavar="PATH",
                        help="Specific file to upload (default: newest report in output_dir, or auto-generated test file)")

    # reindex
    reindex_p = sub.add_parser(
        "reindex",
        help="Generate dashboard summary sidecars for existing reports (idempotent)",
    )
    reindex_p.add_argument("--force", action="store_true",
                           help="Regenerate sidecars even when they already exist")

    # selftest
    selftest_p = sub.add_parser(
        "selftest",
        help="Production smoke test: config, log writability, log source, dry-run report, share connectivity",
    )
    selftest_p.add_argument("--date", default=None, metavar="YYYY-MM-DD",
                            help="Date to dry-run (default: yesterday)")
    selftest_p.add_argument("--skip-share", action="store_true",
                            help="Skip the share connectivity check even if enabled")
    selftest_p.add_argument("--skip-sites", action="store_true",
                            help="Skip the network catalog SFTP connection check")

    # rawlog
    rawlog_p = sub.add_parser(
        "rawlog",
        help="Raw ZPA records of a user/SessionID in a time window (local time)",
    )
    rawlog_p.add_argument("--user", default=None, help="Username (case-insensitive exact match)")
    rawlog_p.add_argument("--session-id", action="append", default=None, metavar="SID",
                          help="Restrict to a SessionID (repeatable)")
    rawlog_p.add_argument("--date", default=None, help="Whole local day YYYY-MM-DD")
    rawlog_p.add_argument("--from", dest="time_from", default=None, metavar="TIME",
                          help="Window start, local time: 'YYYY-MM-DD HH:MM[:SS]'")
    rawlog_p.add_argument("--to", dest="time_to", default=None, metavar="TIME",
                          help="Window end, local time (default: end of the --from day)")
    rawlog_p.add_argument("--all-clients", action="store_true",
                          help="Also show non-zapp client types (excluded from the report)")
    rawlog_p.add_argument("--records", action="store_true",
                          help="List every record under each SessionID")
    rawlog_p.add_argument("--raw", action="store_true",
                          help="Print the original syslog lines instead of the table")
    rawlog_p.add_argument("--out", default=None, metavar="FILE", help="Write the original syslog lines to FILE")
    rawlog_p.add_argument("--preserve", default=None, metavar="DIR",
                          help="Copy the source log files to DIR and append SHA256SUMS")

    # explain
    explain_p = sub.add_parser(
        "explain",
        help="Rebuild a user's report rows for a day and show which SessionIDs form each row",
    )
    explain_p.add_argument("--user", required=True, help="Username (case-insensitive)")
    explain_p.add_argument("--date", required=True, help="Report date YYYY-MM-DD")
    explain_p.add_argument("--json", action="store_true",
                           help="Machine-readable output (diff it across code versions)")
    explain_p.add_argument("--xlsx", default=None, metavar="FILE",
                           help="Also write the trace as Excel (Records, Sessions, Tracks, Merge decisions)")

    # stats
    stats_p = sub.add_parser("stats", help="Per-day volumes, hourly histogram and gaps")
    stats_p.add_argument("--date", required=True, help="Date YYYY-MM-DD")
    stats_p.add_argument("--top", type=int, default=10, metavar="N", help="Top N users by SessionIDs (default 10)")

    # ingest
    ingest_p = sub.add_parser("ingest", help="Live syslog reception check")
    ingest_p.add_argument("--max-age", type=int, default=15, metavar="MIN",
                          help="Max age in minutes of the last ZPA record (default 15)")
    ingest_p.add_argument("--sample", type=int, default=5, metavar="SEC",
                          help="Seconds to watch the active log grow (0 = skip, default 5)")

    # logfiles
    logfiles_p = sub.add_parser("logfiles", help="Raw log inventory with expected deletion date")
    logfiles_p.add_argument("--warn-days", type=int, default=5, metavar="N",
                            help="Warn when a file is deleted within N days (default 5)")

    # sites (network catalog for site enrichment)
    import site_cli
    site_cli.add_parser(sub)

    # help
    help_p = sub.add_parser("help", help="Every command with its options")
    help_p.add_argument("topic", nargs="*", metavar="COMMAND",
                        help="Show the full help of one command (e.g. regen, sites fetch)")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 1
    if args.command == "help":
        return cmd_help(args, parser)

    config = Config(args.config)
    setup_logging(config.app_log_dir, config.app_log_file)

    if args.command == "health":
        return cmd_health(args, config)
    elif args.command == "regen":
        return cmd_regen(args, config)
    elif args.command == "test-share":
        return cmd_test_share(args, config)
    elif args.command == "reindex":
        return cmd_reindex(args, config)
    elif args.command == "selftest":
        return cmd_selftest(args, config)
    elif args.command == "sites":
        return site_cli.run(args, config)

    # Debug commands live in their own module to keep this file focused.
    import debug_tools
    handler = {
        "rawlog": debug_tools.cmd_rawlog,
        "explain": debug_tools.cmd_explain,
        "stats": debug_tools.cmd_stats,
        "ingest": debug_tools.cmd_ingest,
        "logfiles": debug_tools.cmd_logfiles,
    }[args.command]
    return handler(args, config)


if __name__ == "__main__":
    sys.exit(main())
