"""Debug and forensics helpers behind the zpa-siem-ctl diagnostic commands.

Commands implemented here (wired in zpa_siem_ctl.py):
    rawlog    Raw ZPA records for a user / SessionID in a time window
    explain   How the report rows of a user/day are built from the raw sessions
    stats     Volume statistics for one day (client types, hourly histogram, gaps)
    ingest    Live syslog reception check (rsyslog, listener, peers, freshness)
    logfiles  Inventory of the raw log files with coverage and expected deletion

Everything is read-only on the raw logs. The only writes are the files the
operator explicitly asks for (--out, --preserve).

Timestamps in the ZPA payload are UTC; every time printed here is converted to
the configured timezone so it can be compared 1:1 with the Excel report.
"""

import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
from typing import Dict, Iterator, List, Optional, Tuple
from zoneinfo import ZoneInfo

from session_parser import (
    MIN_SESSION_DURATION_SECONDS,
    USER_CLIENT_TYPE,
    _version_major,
    build_sessions,
    format_duration,
    parse_log_timestamp,
    parse_syslog_prefix,
    parse_timestamp,
)

UTC = timezone.utc
ROTATED_RE = re.compile(r"^zpa\.log-(\d{8})(\.gz)?$")
ACTIVE_LOG = "zpa.log"
LOGROTATE_CONF = "/etc/logrotate.d/zpa"
DEFAULT_ROTATE_COUNT = 30


# ---------------------------------------------------------------------------
# Log file discovery
# ---------------------------------------------------------------------------

def list_log_files(log_dir: str) -> List[Tuple[str, Optional[date]]]:
    """Return (path, rotation_date) for every ZPA log file, oldest first.

    The active zpa.log has rotation_date None and is always listed last.
    """
    rotated = []
    for path in glob.glob(os.path.join(log_dir, "zpa.log-*")):
        m = ROTATED_RE.match(os.path.basename(path))
        if m:
            rotated.append((path, datetime.strptime(m.group(1), "%Y%m%d").date()))
    rotated.sort(key=lambda x: (x[1], x[0]))
    active = os.path.join(log_dir, ACTIVE_LOG)
    if os.path.exists(active):
        rotated.append((active, None))
    return rotated


def files_for_range(log_dir: str, first_day: date, last_day: date,
                    today: Optional[date] = None) -> List[str]:
    """Log files that may contain records for local days first_day..last_day.

    logrotate runs at ~03:00 and names the file after the rotation day, so
    zpa.log-YYYYMMDD holds the previous day from ~03:00 plus the first hours
    of YYYYMMDD. Day D therefore lives in zpa.log-D and zpa.log-(D+1). One
    extra file (D+2) is included so sessions that start late on the last day
    still show their DISCONNECTED record.
    """
    today = today or date.today()
    lo, hi = first_day, last_day + timedelta(days=2)
    out = [p for p, rot in list_log_files(log_dir)
           if rot is not None and lo <= rot <= hi]
    active = os.path.join(log_dir, ACTIVE_LOG)
    if hi >= today and os.path.exists(active):
        out.append(active)
    return out


def iter_lines(path: str) -> Iterator[str]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, mode="rt", encoding="utf-8", errors="replace") as f:
        yield from f


def parse_payload(line: str) -> Optional[dict]:
    idx = line.find("{")
    if idx == -1:
        return None
    try:
        rec = json.loads(line[idx:])
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def file_date_hint(path: str) -> date:
    """Date used to infer the year of syslog prefixes (they carry none)."""
    m = ROTATED_RE.match(os.path.basename(path))
    return datetime.strptime(m.group(1), "%Y%m%d").date() if m else date.today()


def record_time(line: str, rec: dict, tz: ZoneInfo, hint: date) -> Optional[datetime]:
    """When the record was emitted: LogTimestamp when the ZPA log template
    includes it, otherwise the syslog receive time."""
    return parse_log_timestamp(rec.get("LogTimestamp", "")) or parse_syslog_prefix(line, tz, hint)


# ---------------------------------------------------------------------------
# Time window helpers
# ---------------------------------------------------------------------------

def parse_local(value: str, tz: ZoneInfo, end_of_day: bool = False) -> datetime:
    """Parse 'YYYY-MM-DD' or 'YYYY-MM-DD HH:MM[:SS]' as local time in tz."""
    value = value.strip().replace("T", " ")
    if len(value) == 10:
        d = datetime.strptime(value, "%Y-%m-%d").date()
        t = time(23, 59, 59) if end_of_day else time(0, 0, 0)
        return datetime.combine(d, t, tzinfo=tz)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=tz)
        except ValueError:
            continue
    raise ValueError(f"invalid date/time '{value}' (use YYYY-MM-DD or 'YYYY-MM-DD HH:MM[:SS]')")


def day_window(day: str, tz: ZoneInfo) -> Tuple[datetime, datetime]:
    """[start, end) of a local calendar day, as used by report_generator."""
    start = datetime.combine(datetime.strptime(day, "%Y-%m-%d").date(), time(0), tzinfo=tz)
    return start, start + timedelta(days=1)


def fmt_local(dt: Optional[datetime], tz: ZoneInfo) -> str:
    return dt.astimezone(tz).strftime("%d/%m %H:%M:%S") if dt else "-"


# ---------------------------------------------------------------------------
# Per-SessionID summary
# ---------------------------------------------------------------------------

class SessionInfo:
    """Everything seen for one SessionID, plus the raw lines when requested."""

    __slots__ = ("sid", "username", "client_type", "first_auth", "unauth",
                 "last_status", "version", "platform", "hostnames",
                 "public_ips", "private_ips", "cities", "trusted",
                 "records", "lines")

    def __init__(self, sid: str, rec: dict):
        self.sid = sid
        self.username = rec.get("Username", "")
        self.client_type = rec.get("ClientType", "")
        self.first_auth = parse_timestamp(rec.get("TimestampAuthentication", ""))
        self.unauth = None
        self.last_status = ""
        self.version = ""
        self.platform = ""
        self.hostnames: Dict[str, None] = {}
        self.public_ips: Dict[str, None] = {}
        self.private_ips: Dict[str, None] = {}
        self.cities: Dict[str, None] = {}
        self.trusted = ""
        self.records: List[dict] = []
        self.lines: List[str] = []

    def add(self, rec: dict, line: str, rec_time: Optional[datetime] = None) -> None:
        status = rec.get("SessionStatus", "")
        self.last_status = status
        # Mirror _SessionAcc: the first DISCONNECTED freezes the end time.
        if status == "ZPN_STATUS_DISCONNECTED" and self.unauth is None:
            self.unauth = parse_timestamp(rec.get("TimestampUnAuthentication", ""))
        for key, bucket in (("Hostname", self.hostnames), ("PublicIP", self.public_ips),
                            ("PrivateIP", self.private_ips), ("City", self.cities)):
            val = rec.get(key)
            if val:
                bucket[val] = None
        self.version = rec.get("Version", "") or self.version
        self.platform = rec.get("Platform", "") or self.platform
        self.trusted = ", ".join(rec.get("TrustedNetworksNames") or [])
        self.records.append({
            "log_ts": rec_time,
            "status": status,
            "public_ip": rec.get("PublicIP", ""),
            "private_ip": rec.get("PrivateIP", ""),
            "bytes_rx": rec.get("TotalBytesRx", 0),
            "bytes_tx": rec.get("TotalBytesTx", 0),
        })
        self.lines.append(line)

    @property
    def duration(self) -> Optional[float]:
        if self.first_auth and self.unauth:
            return (self.unauth - self.first_auth).total_seconds()
        return None

    def overlaps(self, start: datetime, end: datetime) -> bool:
        if self.first_auth is None or self.first_auth > end:
            return False
        return self.unauth is None or self.unauth >= start

    def report_verdict(self, max_client_version: int = 0) -> str:
        """Would the report pipeline keep this SessionID? (same filters as build_sessions)"""
        if self.client_type != USER_CLIENT_TYPE:
            return f"excluded: ClientType {self.client_type.replace('zpn_client_type_', '') or '?'}"
        major = _version_major(self.version)
        if max_client_version > 0 and major is not None and major > max_client_version:
            return f"excluded: version {self.version} > {max_client_version}"
        dur = self.duration
        if dur is not None and dur < MIN_SESSION_DURATION_SECONDS:
            return f"excluded: auth probe ({dur:.1f}s < {MIN_SESSION_DURATION_SECONDS}s)"
        if self.first_auth is None:
            return "excluded: no TimestampAuthentication"
        return "kept (in corso)" if self.unauth is None else "kept"


def collect_sessions(paths: List[str], user: Optional[str] = None,
                     session_ids: Optional[List[str]] = None,
                     tz: ZoneInfo = UTC) -> Dict[str, SessionInfo]:
    """Scan paths and group the records of one user and/or SessionIDs.

    A cheap substring test on the raw line runs before json.loads, so a full
    day of traffic is scanned in seconds when filtering on a single user.
    """
    user_l = user.lower() if user else None
    sids = set(session_ids or [])
    sessions: Dict[str, SessionInfo] = {}
    for path in paths:
        hint = file_date_hint(path)
        for line in iter_lines(path):
            if user_l and user_l not in line.lower():
                continue
            if sids and not user_l and not any(s in line for s in sids):
                continue
            rec = parse_payload(line)
            if rec is None:
                continue
            if user_l and (rec.get("Username") or "").lower() != user_l:
                continue
            sid = rec.get("SessionID")
            if not sid or (sids and sid not in sids):
                continue
            info = sessions.get(sid)
            if info is None:
                info = sessions[sid] = SessionInfo(sid, rec)
            info.add(rec, line, record_time(line, rec, tz, hint))
    return sessions


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def print_table(headers: List[str], rows: List[List[str]], indent: str = "  ") -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    fmt = indent + "  ".join("{:<%d}" % w for w in widths)
    print(fmt.format(*headers).rstrip())
    print(fmt.format(*("-" * w for w in widths)).rstrip())
    for row in rows:
        print(fmt.format(*(str(c) for c in row)).rstrip())


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _join(values: Dict[str, None], limit: int = 3) -> str:
    items = list(values)
    if len(items) > limit:
        return ", ".join(items[:limit]) + f" (+{len(items) - limit})"
    return ", ".join(items)


def _print_sources(paths: List[str]) -> None:
    print(f"Sources ({len(paths)}):")
    for p in paths:
        print(f"  {p}")


# ---------------------------------------------------------------------------
# rawlog
# ---------------------------------------------------------------------------

def cmd_rawlog(args, config) -> int:
    tz = config.timezone
    log_dir = args.log_dir or config.log_dir
    if not args.user and not args.session_id:
        print("ERROR: specify --user and/or --session-id", file=sys.stderr)
        return 1
    try:
        if args.date:
            start = parse_local(args.date, tz)
            end = parse_local(args.date, tz, end_of_day=True)
        elif args.time_from:
            start = parse_local(args.time_from, tz)
            end = parse_local(args.time_to, tz, end_of_day=True) if args.time_to \
                else parse_local(args.time_from[:10], tz, end_of_day=True)
        else:
            print("ERROR: specify --date or --from/--to", file=sys.stderr)
            return 1
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if end < start:
        print("ERROR: --to is before --from", file=sys.stderr)
        return 1

    paths = files_for_range(log_dir, start.date(), end.date())
    if not paths:
        print(f"No log files cover {start.date()}..{end.date()} in {log_dir} "
              f"(beyond retention? see `zpa-siem-ctl logfiles`)", file=sys.stderr)
        return 1

    print(f"Window: {start:%Y-%m-%d %H:%M:%S} -> {end:%Y-%m-%d %H:%M:%S} {config.timezone_name} "
          f"(UTC {start.astimezone(UTC):%Y-%m-%d %H:%M:%S} -> {end.astimezone(UTC):%Y-%m-%d %H:%M:%S})")
    if args.user:
        print(f"User:   {args.user}")
    if args.session_id:
        print(f"SessionID: {', '.join(args.session_id)}")
    _print_sources(paths)
    print()

    sessions = collect_sessions(paths, args.user, args.session_id, tz)
    selected = sorted(
        (s for s in sessions.values() if s.overlaps(start, end)),
        key=lambda s: (s.first_auth, s.sid),
    )
    if not args.all_clients:
        hidden = [s for s in selected if s.client_type != USER_CLIENT_TYPE]
        selected = [s for s in selected if s.client_type == USER_CLIENT_TYPE]
    else:
        hidden = []
    n_records = sum(len(s.records) for s in selected)

    if args.raw:
        for s in selected:
            for line in s.lines:
                sys.stdout.write(line)
    else:
        print(f"SessionIDs overlapping the window: {len(selected)} ({n_records} raw records)")
        if hidden:
            print(f"  ({len(hidden)} non-zapp SessionIDs hidden, use --all-clients to show them)")
        print()
        max_ver = config.max_client_version
        rows = []
        for s in selected:
            dur = s.duration
            rows.append([
                fmt_local(s.first_auth, tz),
                fmt_local(s.unauth, tz) if s.unauth else "in corso",
                format_duration(dur) if dur is not None else "-",
                s.sid, len(s.records), _join(s.hostnames, 1),
                _join(s.public_ips), _join(s.private_ips), _join(s.cities, 2),
                s.trusted, s.report_verdict(max_ver),
            ])
        if rows:
            print_table(["START", "END", "DURATION", "SESSION ID", "RECS", "DEVICE",
                         "PUBLIC IP", "PRIVATE IP", "CITY", "TRUSTED NET", "REPORT"], rows)
        if args.records:
            for s in selected:
                print(f"\n  SessionID {s.sid}")
                print_table(
                    ["REC TIME", "STATUS", "PUBLIC IP", "PRIVATE IP", "BYTES RX", "BYTES TX"],
                    [[fmt_local(r["log_ts"], tz), r["status"].replace("ZPN_STATUS_", ""),
                      r["public_ip"], r["private_ip"], r["bytes_rx"], r["bytes_tx"]]
                     for r in s.records],
                    indent="    ",
                )

    out = sys.stderr if args.raw else sys.stdout
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            for s in selected:
                f.writelines(s.lines)
        print(f"\nRaw lines written: {args.out} ({n_records} lines, "
              f"sha256 {sha256_file(args.out)})", file=out)

    if args.preserve:
        os.makedirs(args.preserve, exist_ok=True)
        sums = []
        for p in paths:
            dest = os.path.join(args.preserve, os.path.basename(p))
            if os.path.basename(p) == ACTIVE_LOG:
                # The active file is still being written: snapshot with a timestamp.
                dest += datetime.now().strftime(".snapshot-%Y%m%dT%H%M%S")
            shutil.copy2(p, dest)
            sums.append(f"{sha256_file(dest)}  {os.path.basename(dest)}")
        with open(os.path.join(args.preserve, "SHA256SUMS"), "a", encoding="utf-8") as f:
            f.write("\n".join(sums) + "\n")
        print(f"Source files preserved in {args.preserve} (SHA256SUMS updated)", file=out)

    return 0 if selected else 2


# ---------------------------------------------------------------------------
# explain
# ---------------------------------------------------------------------------

def cmd_explain(args, config) -> int:
    """Rebuild a user's rows for a day and explain them (same code as the
    dashboard drawer, see log_trace.build_trace)."""
    import log_trace

    log_dir = args.log_dir or config.log_dir
    output_dir = args.output_dir or config.output_dir
    try:
        datetime.strptime(args.date, "%Y-%m-%d")
    except ValueError:
        print("ERROR: date must be YYYY-MM-DD", file=sys.stderr)
        return 1
    try:
        t = log_trace.build_trace(config, args.date, args.user,
                                  log_dir=log_dir, output_dir=output_dir)
    except log_trace.TraceUnavailable as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if not t["raw_available"]:
        print(f"ERROR: raw logs for {args.date} are no longer on the server "
              f"(purged around {t['raw_available_until']}); only the report rows remain.",
              file=sys.stderr)
        return 1

    mismatch = (any(tr["report_match"] != "exact" for tr in t["tracks"])
                or bool(t["report_only_rows"]))
    if getattr(args, "xlsx", None):
        with open(args.xlsx, "wb") as f:
            f.write(log_trace.trace_to_xlsx(t))
        print(f"Excel trace written: {args.xlsx} (sha256 {sha256_file(args.xlsx)})",
              file=sys.stderr)
    if getattr(args, "json", False):
        for r in t["records"]:
            r.pop("raw", None)
        json.dump(t, sys.stdout, indent=1, ensure_ascii=False)
        print()
        return 3 if (mismatch and t["report"]) else 0

    print(f"Explain {t['user']} on {t['date']} ({t['timezone']}), "
          f"record time: {t['time_source']}")
    print(f"Sources: {', '.join(s['file'] for s in t['sources'])}")
    sessions = {s["sid"]: s for s in t["sessions"]}
    decisions = {d["sid"]: d for d in t["merge_decisions"]}

    print(f"\nRows rebuilt from raw logs: {len(t['tracks'])}")
    for tr in t["tracks"]:
        print(f"\n  Track {tr['index']}: {tr['start']} -> {tr['end']}  ({tr['duration']})"
              f"   report: {tr['report_match']}"
              f"{' (' + ', '.join(tr['report_diff']) + ')' if tr.get('report_diff') else ''}")
        print(f"    Public IP:  {tr['main_public_ip'] or '-'}"
              f"{'  other: ' + ', '.join(tr['other_public_ips']) if tr['other_public_ips'] else ''}")
        print(f"    Private IP: {tr['main_private_ip'] or '-'}"
              f"{'  other: ' + ', '.join(tr['other_private_ips']) if tr['other_private_ips'] else ''}")
        print(f"    City: {tr['city'] or '-'}  Device: {tr['device'] or '-'}  "
              f"Trusted: {tr['trusted_network'] or '-'}")
        flags = [f"last activity {tr['last_activity']}", tr["end_reason"]]
        if tr["attempts"]:
            flags.append(f"{tr['attempts']} of {tr['sessions']} SessionIDs are connection attempts")
        if tr["stale_tunnel"]:
            flags.append("STALE TUNNEL (open until the timeout while a newer row was active)")
        if tr["parallel_to"]:
            flags.append("parallel to " + ", ".join(tr["parallel_to"]))
        if tr["via_pse"]:
            flags.append("via PSE")
        if tr["probe_public_ip"]:
            flags.append(f"egress {tr['probe_public_ip']} (from probe)")
        if tr["logged_end"]:
            flags.append(f"logged end {tr['logged_end']}")
        print(f"    Activity: {'; '.join(flags)}")
        rows = []
        for sid in tr["session_ids"]:
            s, d = sessions.get(sid, {}), decisions.get(sid, {})
            rows.append([sid, s.get("start") or "-", s.get("end") or "in corso",
                         ", ".join(s.get("public_ips", [])), ", ".join(s.get("private_ips", [])),
                         d.get("action", "-"), d.get("detail", "")])
        print_table(["SESSION ID", "START", "END", "PUBLIC IP", "PRIVATE IP", "DECISION", "WHY"],
                    rows, indent="      ")
        if tr["report_match"] == "changed" and tr["report_row"]:
            rr = tr["report_row"]
            print(f"    On disk: {rr.get('session_start')} -> {rr.get('session_end')} ({rr.get('duration')}), "
                  f"SessionIDs {', '.join(rr.get('session_ids') or []) or '?'}")

    # Why each new track was started (the split decisions, in order)
    splits = [d for d in t["merge_decisions"] if d["action"] == "new_track" and d["rule"] != "first"]
    if splits:
        print(f"\nWhy tracks were split ({len(splits)}):")
        for rule, n in Counter(d["rule"] for d in splits).most_common():
            print(f"  {n:>4}  {rule}")

    dropped = [s for s in t["sessions"] if s["track"] is None]
    if dropped:
        print(f"\nSessionIDs not in any row: {len(dropped)}")
        print_table(["SESSION ID", "DAY", "START", "END", "CLIENT", "RECS", "REASON"],
                    [[s["sid"], s["start_day"] or "-", s["start"] or "-", s["end"] or "in corso",
                      s["client_type"], s["records"], s["verdict"]] for s in dropped])

    print()
    if not t["report"]:
        print(f"No JSON report for {args.date} in {output_dir}.")
        return 0
    print(f"On-disk report: {t['report']['file']} (generated_at {t['report']['generated_at']})")
    for r in t["report_only_rows"]:
        print(f"  only in report on disk: {r.get('session_start')} -> {r.get('session_end')}")
    if not mismatch:
        print("  Matches the rebuilt rows.")
        return 0
    print("  Differences usually mean the report was generated before all logs arrived "
          "(nightly run with sessions still open, or on-demand partial) or by another code "
          f"version. Rebuild with: zpa-siem-ctl regen {args.date}")
    return 3


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------

def compute_day_stats(paths: List[str], day: str, tz: ZoneInfo, top: int = 10) -> dict:
    start, end = day_window(day, tz)
    hourly = [0] * 24
    client_types: Counter = Counter()
    statuses: Counter = Counter()
    users_sids: Dict[str, set] = {}
    stats = {"lines": 0, "non_json": 0, "no_time": 0, "other_days": 0, "in_day": 0,
             "time_source": Counter()}
    for path in paths:
        hint = file_date_hint(path)
        for line in iter_lines(path):
            stats["lines"] += 1
            rec = parse_payload(line)
            if rec is None:
                stats["non_json"] += 1
                continue
            ts = parse_log_timestamp(rec.get("LogTimestamp", ""))
            if ts is not None:
                stats["time_source"]["LogTimestamp"] += 1
            else:
                ts = parse_syslog_prefix(line, tz, hint)
                if ts is None:
                    stats["no_time"] += 1
                    continue
                stats["time_source"]["syslog receive time"] += 1
            if not (start <= ts < end):
                stats["other_days"] += 1
                continue
            stats["in_day"] += 1
            hourly[ts.astimezone(tz).hour] += 1
            ctype = rec.get("ClientType", "") or "(none)"
            client_types[ctype] += 1
            statuses[rec.get("SessionStatus", "") or "(none)"] += 1
            if ctype == USER_CLIENT_TYPE and rec.get("Username") and rec.get("SessionID"):
                users_sids.setdefault(rec["Username"], set()).add(rec["SessionID"])
    stats.update({
        "hourly": hourly,
        "client_types": client_types.most_common(),
        "statuses": statuses.most_common(),
        "users": len(users_sids),
        "sessions": sum(len(v) for v in users_sids.values()),
        "top_users": sorted(((u, len(v)) for u, v in users_sids.items()),
                            key=lambda x: (-x[1], x[0]))[:top],
    })
    return stats


def gap_hours(hourly: List[int], day: str, tz: ZoneInfo,
              now: Optional[datetime] = None) -> List[int]:
    """Hours with zero records, ignoring hours that are still in the future."""
    now = (now or datetime.now(tz)).astimezone(tz)
    start, _ = day_window(day, tz)
    return [h for h, n in enumerate(hourly)
            if n == 0 and start + timedelta(hours=h + 1) <= now]


def cmd_stats(args, config) -> int:
    tz = config.timezone
    log_dir = args.log_dir or config.log_dir
    try:
        start, _ = day_window(args.date, tz)
    except ValueError:
        print("ERROR: date must be YYYY-MM-DD", file=sys.stderr)
        return 1
    # Here we want only the files holding the day itself, no extra tail file.
    paths = [p for p in files_for_range(log_dir, start.date(), start.date())
             if not p.endswith((start.date() + timedelta(days=2)).strftime("%Y%m%d"))
             and not p.endswith((start.date() + timedelta(days=2)).strftime("%Y%m%d") + ".gz")]
    if not paths:
        print(f"No log files cover {args.date} in {log_dir}", file=sys.stderr)
        return 1
    print(f"Stats for {args.date} ({config.timezone_name})")
    _print_sources(paths)
    print("Scanning (every record is parsed, this can take a few minutes on busy days)...\n")

    st = compute_day_stats(paths, args.date, tz, top=args.top)
    print(f"Lines read:            {st['lines']}")
    print(f"  non-JSON lines:      {st['non_json']}")
    print(f"  no usable time:      {st['no_time']}")
    print(f"  other days:          {st['other_days']}")
    print(f"Records in {args.date}: {st['in_day']}")
    print("Time source:           " + ", ".join(f"{k} {v}" for k, v in st["time_source"].items()))
    print(f"Users (zapp):          {st['users']}")
    print(f"SessionIDs (zapp):     {st['sessions']}")

    print("\nBy ClientType:")
    for k, v in st["client_types"]:
        print(f"  {v:>10}  {k}")
    print("\nBy SessionStatus:")
    for k, v in st["statuses"]:
        print(f"  {v:>10}  {k}")

    print("\nRecords per hour (local time):")
    peak = max(st["hourly"]) or 1
    gaps = gap_hours(st["hourly"], args.date, tz)
    for h, n in enumerate(st["hourly"]):
        bar = "#" * int(40 * n / peak)
        flag = "  <-- GAP: no records" if h in gaps else ""
        print(f"  {h:02d}:00  {n:>9}  {bar}{flag}")

    if st["top_users"]:
        print(f"\nTop {len(st['top_users'])} users by SessionIDs:")
        for u, n in st["top_users"]:
            print(f"  {n:>6}  {u}")

    if gaps:
        print(f"\nWARNING: {len(gaps)} hour(s) without records. Check rsyslog and the "
              "ZPA Log Receiver for that period (zpa-siem-ctl ingest).")
        return 1
    return 0


# ---------------------------------------------------------------------------
# ingest
# ---------------------------------------------------------------------------

def read_last_line(path: str, chunk: int = 65536) -> str:
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - chunk))
        data = f.read().decode("utf-8", errors="replace")
    lines = [ln for ln in data.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _run(cmd: List[str]) -> Tuple[int, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return res.returncode, (res.stdout or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


def cmd_ingest(args, config) -> int:
    import time as _time

    tz = config.timezone
    log_dir = args.log_dir or config.log_dir
    port = config.syslog_port
    problems = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"  [{'OK  ' if ok else 'FAIL'}] {name}{(': ' + detail) if detail else ''}")
        if not ok:
            problems.append(name)

    print(f"Syslog ingestion check (port {port}/{config.syslog_protocol}, {log_dir})\n")

    rc, out = _run(["systemctl", "is-active", "rsyslog"])
    check("rsyslog service", out == "active", out or f"exit {rc}")

    rc, out = _run(["ss", "-Hltn", f"sport = :{port}"])
    check(f"listening on TCP/{port}", rc == 0 and bool(out), "yes" if out else "no listener")

    rc, out = _run(["ss", "-Htn", "state", "established", f"( sport = :{port} )"])
    peers = sorted({ln.split()[-1].rsplit(":", 1)[0] for ln in out.splitlines() if ln.split()}) \
        if rc == 0 else []
    print(f"  [INFO] connected senders: {len(peers)}{(' (' + ', '.join(peers) + ')') if peers else ''}")

    active = os.path.join(log_dir, ACTIVE_LOG)
    if not os.path.exists(active):
        check(f"{active}", False, "missing (nothing received since the last rotation?)")
    else:
        st = os.stat(active)
        mtime_age = _time.time() - st.st_mtime
        print(f"  [INFO] {active}: {st.st_size / 1048576:.1f} MiB, "
              f"last write {int(mtime_age)}s ago")
        rec = parse_payload(read_last_line(active))
        log_ts = parse_log_timestamp(rec.get("LogTimestamp", "")) if rec else None
        if log_ts:
            age_min = (datetime.now(UTC) - log_ts).total_seconds() / 60
            check("last ZPA record fresh", age_min <= args.max_age,
                  f"LogTimestamp {log_ts.astimezone(tz):%Y-%m-%d %H:%M:%S} "
                  f"({age_min:.0f} min ago, threshold {args.max_age} min)")
        else:
            check("last ZPA record fresh", False, "last line has no parsable ZPA payload")

        if args.sample > 0:
            size_before = os.path.getsize(active)
            _time.sleep(args.sample)
            try:
                grown = os.path.getsize(active) - size_before
            except OSError:
                grown = 0
            if grown < 0:
                print("  [INFO] file rotated during the sample")
            else:
                check(f"log growing over {args.sample}s", grown > 0,
                      f"+{grown} bytes ({grown / args.sample:.0f} B/s)")

    for label, path in (("log dir", log_dir), ("report dir", args.output_dir or config.output_dir)):
        try:
            du = shutil.disk_usage(path)
            free_pct = 100 * du.free / du.total
            check(f"disk free ({label} {path})", free_pct >= 10,
                  f"{du.free / 1073741824:.1f} GiB free ({free_pct:.0f}%)")
        except OSError as exc:
            check(f"disk free ({label} {path})", False, str(exc))

    print()
    if problems:
        print(f"INGEST CHECK FAILED: {', '.join(problems)}")
        return 1
    print("Ingestion OK.")
    return 0


# ---------------------------------------------------------------------------
# logfiles
# ---------------------------------------------------------------------------

def rotate_count(conf_path: str = LOGROTATE_CONF) -> int:
    try:
        with open(conf_path, encoding="utf-8") as f:
            for line in f:
                m = re.match(r"\s*rotate\s+(\d+)", line)
                if m:
                    return int(m.group(1))
    except OSError:
        pass
    return DEFAULT_ROTATE_COUNT


def cmd_logfiles(args, config) -> int:
    log_dir = args.log_dir or config.log_dir
    files = list_log_files(log_dir)
    if not files:
        print(f"No ZPA log files in {log_dir}")
        return 1
    keep = rotate_count()
    today = date.today()
    print(f"ZPA raw log files in {log_dir} (logrotate keeps {keep} rotations)\n")
    rows = []
    expiring = []
    for path, rot in files:
        size = f"{os.path.getsize(path) / 1048576:.1f} MiB"
        if rot is None:
            rows.append([os.path.basename(path), size, "since last rotation (live)", "-", "-"])
            continue
        covers = f"{rot - timedelta(days=1):%Y-%m-%d} ~03:00 -> {rot:%Y-%m-%d} ~03:00"
        # A daily rotation drops the oldest file once `keep` newer ones exist.
        deleted_on = rot + timedelta(days=keep)
        left = (deleted_on - today).days
        rows.append([os.path.basename(path), size, covers,
                     f"{deleted_on:%Y-%m-%d}", f"{left}d" if left >= 0 else "overdue"])
        if 0 <= left <= args.warn_days:
            expiring.append((rot - timedelta(days=1), deleted_on))
    print_table(["FILE", "SIZE", "COVERS (local, approx)", "DELETED ~", "LEFT"], rows)
    if expiring:
        print(f"\nWARNING: data of {len(expiring)} day(s) will be deleted within "
              f"{args.warn_days} days: "
              + ", ".join(f"{d:%Y-%m-%d}" for d, _ in expiring))
        print("  Preserve what you need with: zpa-siem-ctl rawlog --date YYYY-MM-DD "
              "--user USER --preserve /root/evidence-YYYYMMDD")
    return 0
