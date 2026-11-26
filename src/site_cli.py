"""`zpa-siem-ctl sites ...`: network catalog management commands.

Exit codes: 0 success, 1 operation failed or rejected, 2 usage error,
3 feature disabled in config (`validate` works offline on any file).
State-writing commands (fetch, import, rollback) hold the catalog lock.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime

import site_catalog as sc
import site_fetch as sf
import site_options
from app_logger import get_logger

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_DISABLED = 0, 1, 2, 3

log = get_logger(__name__)

QUALITY_LABELS = sc.QUALITY_LABELS


def add_parser(sub) -> None:
    p = sub.add_parser("sites", help="Network catalog (site enrichment): fetch, status, quality")
    s = p.add_subparsers(dest="sites_command")
    f = s.add_parser("fetch", help="Download the catalog via SFTP, validate, accept if valid")
    f.add_argument("--dry-run", action="store_true", help="Download and validate only")
    f.add_argument("--no-retry", action="store_true", help="Do not retry transport errors")
    f.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                   help="Wait for the catalog lock instead of failing at once")
    i = s.add_parser("import", help="Validate a local file and make it current")
    i.add_argument("file")
    v = s.add_parser("validate", help="Parse and validate a file (never changes state)")
    v.add_argument("file")
    v.add_argument("--json", action="store_true")
    st = s.add_parser("status", help="Current catalog, age and last attempts")
    st.add_argument("--json", action="store_true")
    lk = s.add_parser("lookup", help="Resolve an IP with the report rules")
    lk.add_argument("ip")
    lk.add_argument("--trusted", default=None, metavar="NAME",
                    help="Trusted Network value of the row (default: gate assumed satisfied)")
    q = s.add_parser("quality", help="Data quality report of the current catalog")
    q.add_argument("--category", default=None, metavar="C",
                   help="Only this category (see the summary for the names)")
    q.add_argument("--json", action="store_true")
    s.add_parser("history", help="Archived catalog versions")
    rb = s.add_parser("rollback", help="Make an archived version current again")
    rb.add_argument("version", help="Archive file name, timestamp prefix or sha8")
    s.add_parser("test-connection", help="Connect to SFTP and check the remote file")
    o = s.add_parser("options", help="Show or change the report options (also on the "
                                     "dashboard Sites page)")
    o.add_argument("--enrich", choices=("on", "off"), default=None,
                   help="Also write the report with the site columns")
    o.add_argument("--share", choices=("standard", "sites"), default=None,
                   help="Report variant the share upload sends")
    o.add_argument("--reset", action="store_true",
                   help="Forget the changes: config.ini values apply again")
    o.add_argument("--json", action="store_true", help="Machine-readable output")


def run(args, config) -> int:
    cmd = getattr(args, "sites_command", None)
    if not cmd:
        print("usage: zpa-siem-ctl sites {fetch,import,validate,status,lookup,quality,"
              "history,rollback,test-connection,options}", file=sys.stderr)
        return EXIT_USAGE
    if cmd != "validate" and not config.sites_enabled:
        print("Site enrichment is disabled ([sites] enabled = false in config.ini).")
        return EXIT_DISABLED
    handler = {
        "fetch": _fetch, "import": _import, "validate": _validate, "status": _status,
        "lookup": _lookup, "quality": _quality, "history": _history,
        "rollback": _rollback, "test-connection": _test_connection, "options": _options,
    }[cmd]
    try:
        return handler(args, config)
    except sf.Busy as exc:
        print(f"BUSY: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except sf.FetchError as exc:
        print(f"FAILED: {exc.reason}: {exc.detail}", file=sys.stderr)
        return EXIT_FAIL


# --- Formatting --------------------------------------------------------------------


def _fmt_at(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return iso or "-"


def _counts_line(c: dict) -> str:
    return (f"{c.get('sites', 0)} active | networks {c.get('networks', 0)} | "
            f"corrected {c.get('corrected', 0)} | discarded {c.get('discarded', 0)} | "
            f"ambiguous {c.get('ambiguous', 0)}")


def _attempt_line(a: dict) -> str:
    extra = f" {a['reason']}" if a.get("reason") else ""
    detail = f" ({a['detail']})" if a.get("detail") else ""
    src = f" {a['source_name']}" if a.get("source_name") else ""
    return f"{_fmt_at(a.get('at'))} {a.get('method', '')} {a.get('outcome', '')}{extra}{src}{detail}"


def _print_attempt(a: dict) -> int:
    print(f"Outcome:     {a['outcome']}" + (f" ({a['reason']})" if a.get("reason") else ""))
    if a.get("detail"):
        print(f"Detail:      {a['detail']}")
    if a.get("source_name"):
        print(f"Source:      {a['source_name']}"
              + (f" (sha {a['source_sha256'][:12]})" if a.get("source_sha256") else ""))
    if a.get("sites") is not None:
        print(f"Sites:       {a['sites']}")
    return EXIT_OK if a["outcome"] in ("accepted", "unchanged", "valid") else EXIT_FAIL


def _print_quality_summary(catalog) -> None:
    counts = {k: v for k, v in catalog.quality_counts().items() if v}
    if not counts:
        print("Quality:     no corrections or discards")
        return
    print("Quality:")
    for cat in sc.QUALITY_CATEGORIES:
        if counts.get(cat):
            print(f"  {counts[cat]:5d}  {QUALITY_LABELS.get(cat, cat)} [{cat}]")


# --- Commands ------------------------------------------------------------------------


def _fetch(args, config) -> int:
    with sf.StateLock(config, wait_seconds=args.wait):
        attempt = sf.fetch(config, dry_run=args.dry_run, retry=not args.no_retry)
    return _print_attempt(attempt)


def _import(args, config) -> int:
    if not os.path.isfile(args.file):
        print(f"File not found: {args.file}", file=sys.stderr)
        return EXIT_USAGE
    with sf.StateLock(config):
        attempt = sf.accept_file(args.file, "import", config,
                                 source_name=os.path.basename(args.file))
    sf.log_attempt(attempt, "import")
    return _print_attempt(attempt)


def _validate(args, config) -> int:
    if not os.path.isfile(args.file):
        print(f"File not found: {args.file}", file=sys.stderr)
        return EXIT_USAGE
    res = sf.validate_file(args.file, config, compare_current=config.sites_enabled)
    cat = res["catalog"]
    if args.json:
        print(json.dumps({
            "valid": res["ok"], "reason": res["reason"], "detail": res["detail"],
            "counts": cat.counts if cat else None,
            "quality": [q.to_dict() for q in cat.quality] if cat else [],
        }, indent=2, ensure_ascii=False))
        return EXIT_OK if res["ok"] else EXIT_FAIL
    print(f"File:        {args.file}")
    print(f"Verdict:     {'VALID' if res['ok'] else 'REJECTED'}"
          + (f" ({res['reason']}: {res['detail']})" if res["reason"] else ""))
    if cat:
        c = cat.counts
        print(f"Rows:        {c.get('rows', 0)} | inactive {c.get('rows_inactive', 0)} "
              f"| skipped {c.get('rows_skipped', 0)}")
        print(f"Sites:       {_counts_line(c)}")
        print(f"Networks:    listed {c.get('networks_listed', 0)} | from gateway "
              f"{c.get('networks_gateway', 0)}")
        _print_quality_summary(cat)
    return EXIT_OK if res["ok"] else EXIT_FAIL


def status_dict(config, attempts_limit: int = 10) -> dict:
    status = sf.read_status(config)
    stale = sf.staleness(config, status)
    return {"enabled": config.sites_enabled, "state": stale["state"],
            "age_days": None if stale["age_days"] is None else round(stale["age_days"], 2),
            "max_age_days": config.sites_max_age_days,
            "current": status.get("current"), "attempts": status.get("attempts", [])[:attempts_limit],
            "options": site_options.get(config)}


def _status(args, config) -> int:
    d = status_dict(config)
    if args.json:
        print(json.dumps(d, indent=2, ensure_ascii=False))
        return EXIT_OK if d["state"] == "ok" else EXIT_FAIL
    cur = d["current"]
    if d["state"] == "missing" or not cur:
        print("Catalog:     MISSING (no accepted catalog yet: run `zpa-siem-ctl sites fetch` "
              "or `sites import FILE`)")
    else:
        verdict = "STALE" if d["state"] == "stale" else "current"
        print(f"Catalog:     {verdict}, accepted {_fmt_at(cur.get('accepted_at'))}, checked "
              f"{_fmt_at(cur.get('checked_at'))} (age {d['age_days']:.0f} d, "
              f"max {d['max_age_days']} d)")
        print(f"Source:      {cur.get('source_name') or '-'} "
              f"(sha {(cur.get('source_sha256') or '')[:12]})")
        print(f"Sites:       {_counts_line(cur.get('counts') or {})}")
    catalog, err = sc.load_current(config)
    if err and err != "missing":
        print(f"WARNING:     current.csv does not parse with the current mapping: {err}")
    if d["attempts"]:
        print(f"Last fetch:  {_attempt_line(d['attempts'][0])}")
        for a in d["attempts"][1:]:
            print(f"             {_attempt_line(a)}")
    for line in options_lines(config):
        print(line)
    return EXIT_OK if d["state"] == "ok" and not err else EXIT_FAIL


def _lookup(args, config) -> int:
    catalog, err = sc.load_current(config)
    print(f"IP:          {args.ip}")
    if args.trusted is None:
        print("Trusted:     assumed (no --trusted given)")
        gate = True
    else:
        gate = sc.trusted_gate(args.trusted, config.sites_trusted_networks)
        print(f"Trusted:     {'yes' if gate else 'no'} ({args.trusted or 'empty'})")
    if catalog is None:
        res = sc.LookupResult(sc.CATALOG_UNAVAILABLE)
    elif not gate:
        res = sc.LookupResult(sc.NOT_TRUSTED)
    else:
        res = sc.resolve_ip(catalog, args.ip)
    print(f"Match:       {res.outcome}")
    if res.site:
        where = ", ".join(x for x in (res.city, res.region) if x)
        print(f"Site:        {res.site}" + (f" ({res.site_type})" if res.site_type else "")
              + (f" - {where}" if where else ""))
    if catalog is not None and gate:
        for site, n in sc.matching_networks(catalog, args.ip):
            print(f"Network:     {n.network} ({n.source}, {n.column}) -> {site.name}")
    if catalog is None:
        print(f"Catalog:     unavailable ({err})")
    else:
        cur = sf.read_status(config).get("current") or {}
        print(f"Catalog:     {_fmt_at(cur.get('accepted_at'))} "
              f"(sha {catalog.source_sha256[:12]})")
    return EXIT_OK if res.outcome in (sc.MATCHED, sc.AMBIGUOUS) else EXIT_FAIL


def _quality(args, config) -> int:
    catalog, err = sc.load_current(config)
    if catalog is None:
        print(f"Catalog unavailable: {err}", file=sys.stderr)
        return EXIT_FAIL
    entries = [q for q in catalog.quality
               if not args.category or q.category == args.category]
    if args.category and args.category not in sc.QUALITY_CATEGORIES:
        print(f"Unknown category {args.category}. Known: {', '.join(sc.QUALITY_CATEGORIES)}",
              file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps({"counts": catalog.counts, "quality": [q.to_dict() for q in entries]},
                         indent=2, ensure_ascii=False))
        return EXIT_OK
    print(f"Catalog:     sha {catalog.source_sha256[:12]} | {_counts_line(catalog.counts)}")
    _print_quality_summary(catalog)
    for cat in sc.QUALITY_CATEGORIES:
        group = [q for q in entries if q.category == cat]
        if not group:
            continue
        print(f"\n{QUALITY_LABELS.get(cat, cat)} [{cat}] ({len(group)})")
        for q in group:
            parts = [q.site or "-"]
            if q.column:
                parts.append(q.column)
            if q.raw:
                parts.append(repr(q.raw))
            if q.detail:
                parts.append(q.detail)
            row = f"row {q.row}: " if q.row else ""
            print(f"  {row}{' | '.join(parts)}")
    return EXIT_OK


def _history(args, config) -> int:
    versions = sf.history(config)
    if not versions:
        print("No archived versions.")
        return EXIT_OK
    print(f"{'Version':<32} {'Accepted':<17} {'Size':>10}")
    for v in versions:
        mark = "  <- current" if v["current"] else ""
        print(f"{v['version']:<32} {v['at'].strftime('%Y-%m-%d %H:%M'):<17} "
              f"{v['size']:>10}{mark}")
    return EXIT_OK


def _rollback(args, config) -> int:
    with sf.StateLock(config):
        attempt = sf.rollback(config, args.version)
    sf.log_attempt(attempt, "rollback")
    return _print_attempt(attempt)


def _test_connection(args, config) -> int:
    info = sf.check_connection(config)
    print(f"Server:      {config.sites_sftp_host}:{config.sites_sftp_port} "
          f"({config.sites_sftp_auth} auth, host key {config.sites_host_key_mode}"
          + (f", {info['host_key_type']}" if info["host_key_type"] else "") + ")")
    print(f"Remote file: {info['remote']} ({info['size']} bytes)")
    print("Connection OK.")
    return EXIT_OK


def _options(args, config) -> int:
    changed = args.reset or args.enrich is not None or args.share is not None
    if args.reset:
        opts = site_options.reset(config)
    elif changed:
        opts = site_options.set_options(
            config, by="cli", enrich=None if args.enrich is None else args.enrich == "on",
            share_report=args.share)
    else:
        opts = site_options.get(config)
    if changed:
        log.info("event=sites_options_changed by=cli enrich=%s share_report=%s reset=%s",
                    opts["enrich"], opts["share_report"], args.reset)
    if args.json:
        print(json.dumps(opts, indent=2))
        return EXIT_OK
    for line in options_lines(config, opts):
        print(line)
    return EXIT_OK


def options_lines(config, opts=None):
    opts = opts or site_options.get(config)
    share = opts["share_report"] if opts["enrich"] else "standard"
    lines = [f"Enrichment:  {'on' if opts['enrich'] else 'off'}"
             + (" (standard report plus the .sites.xlsx/.sites.csv variant)" if opts["enrich"]
                else " (standard report only)"),
             f"Share sends: {share} report"
             + ("" if config.share_enabled else " (share upload disabled in config.ini)")]
    if opts["source"] == "options.json":
        lines.append(f"Changed:     {_fmt_at(opts['changed_at'])} by {opts['changed_by']} "
                     "(`sites options --reset` restores the config.ini values)")
    else:
        lines.append("Source:      config.ini defaults")
    return lines


# --- Integration with health / selftest -----------------------------------------------


def health_lines(config):
    """(ok, lines) for `zpa-siem-ctl health`. ok is False when missing or stale."""
    d = status_dict(config)
    lines = []
    cur = d["current"] or {}
    if d["state"] == "missing":
        lines.append("Sites catalog: MISSING (no accepted catalog)")
    else:
        lines.append(f"Sites catalog: {d['state'].upper()} (checked "
                     f"{_fmt_at(cur.get('checked_at'))}, age {d['age_days']:.1f} d, "
                     f"max {d['max_age_days']} d, {(cur.get('counts') or {}).get('sites', '?')} sites)")
    ok = d["state"] == "ok"
    if d["state"] != "missing":
        # The file exists, but reports can only use it if it still parses
        # with the current settings (e.g. after a column mapping change).
        catalog, err = sc.load_current(config)
        if catalog is None:
            ok = False
            lines.append(f"  UNUSABLE with the current settings: {err}")
        elif catalog.counts["sites"] < config.sites_min_sites:
            ok = False
            lines.append(f"  only {catalog.counts['sites']} usable sites with the current "
                         f"settings (min_sites {config.sites_min_sites}): check the column "
                         "mapping and active_status_values")
        if cur.get("accepted_at"):
            lines.append(f"  content unchanged since {_fmt_at(cur.get('accepted_at'))}")
    last = d["attempts"][0] if d["attempts"] else None
    if last and last.get("outcome") in ("rejected", "failed"):
        lines.append(f"  last attempt: {_attempt_line(last)}")
    lines += ["  " + line for line in options_lines(config)]
    return ok, lines
