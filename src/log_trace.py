"""Log trace: which raw ZPA records produced which report row ("track").

Backs the dashboard drawer (GET /report/<date>/trace?user=...) and can be
used from the CLI. For one user and one report date it:

  1. reads the same raw log files report_generator would read today
     (find_log_sources), keeping only that user's lines;
  2. rebuilds the user's rows with the exact report code (build_sessions),
     collecting the merge decisions (why each SessionID joined a track or
     started a new one);
  3. assigns every raw record to a track, or to the reason it was excluded;
  4. reconciles the rebuilt tracks with the rows of the on-disk report.

The result is plain JSON-serialisable data. Nothing is written to disk.
"""

import glob
import json
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from debug_tools import (
    ACTIVE_LOG,
    ROTATED_RE,
    file_date_hint,
    iter_lines,
    parse_payload,
    record_time,
    rotate_count,
)
import site_options
from report_generator import find_log_sources
from site_catalog import load_current as load_current_catalog
from site_enrichment import enrich_sessions, site_json_fields
from session_parser import (
    USER_CLIENT_TYPE,
    _version_major,
    build_sessions,
    day_window_utc,
    parse_timestamp,
)

MAX_RECORDS = 20000
CACHE_ENTRIES = 4  # each entry can hold up to MAX_RECORDS raw lines


class TraceUnavailable(Exception):
    """Raw logs for the requested date are gone (beyond logrotate retention)."""


class TraceBusy(Exception):
    """Another trace scan is running; the caller should retry shortly."""


# One scan at a time: a scan decompresses a full day of logs and would
# otherwise let a few clicks saturate the CPU of a small VM.
_SCAN_LOCK = threading.Lock()
_CACHE: "OrderedDict[tuple, dict]" = OrderedDict()
_CACHE_LOCK = threading.Lock()


def _short_client(ct: str) -> str:
    return (ct or "").replace("zpn_client_type_", "") or "?"


def _fmt(dt: Optional[datetime], tz) -> Optional[str]:
    return dt.astimezone(tz).strftime("%H:%M:%S") if dt else None


def _fmt_day(dt: Optional[datetime], tz) -> Optional[str]:
    return dt.astimezone(tz).strftime("%Y-%m-%d") if dt else None


def _sources_info(paths: List[str], keep: int) -> "tuple[list, Optional[str]]":
    info, until = [], None
    for p in sorted(paths, key=lambda x: (os.path.basename(x) == ACTIVE_LOG, x)):
        m = ROTATED_RE.match(os.path.basename(p))
        if m:
            rot = datetime.strptime(m.group(1), "%Y%m%d").date()
            covers = f"{rot - timedelta(days=1):%Y-%m-%d} ~03:00 -> {rot:%Y-%m-%d} ~03:00"
            deleted = rot + timedelta(days=keep)
            until = deleted if until is None or deleted < until else until
        else:
            covers = "live file (since the last rotation)"
        info.append({"file": os.path.basename(p), "covers": covers})
    return info, (until.strftime("%Y-%m-%d") if until else None)


def _load_report(output_dir: str, day: str) -> "tuple[Optional[str], Optional[dict]]":
    candidates = sorted(
        p for p in glob.glob(os.path.join(output_dir, f"*{day}*.json"))
        if not p.endswith(".summary.json")
    )
    if not candidates:
        return None, None
    # Prefer the file whose name ends with the date (default pattern).
    exact = [p for p in candidates if os.path.basename(p)[:-5].endswith(day)]
    path = (exact or candidates)[0]
    try:
        with open(path, encoding="utf-8") as f:
            return path, json.load(f)
    except (OSError, ValueError):
        return path, None


def _row_view(row: dict) -> dict:
    """Rebuilt build_sessions row -> same shape as a report JSON row."""
    return {
        "start": row["Session Start"],
        "end": row["Session End"],
        "duration": row["Duration"],
        "main_public_ip": row["Main Public IP"],
        "other_public_ips": [ip for ip in row["Other Public IPs"].split(", ") if ip],
        "main_private_ip": row["Main Private IP"],
        "other_private_ips": [ip for ip in row["Other Private IPs"].split(", ") if ip],
        "city": row["City"],
        "country": row["Country"],
        "device": row["Device"],
        "platform": row["Platform"],
        "client_version": row["Client Version"],
        "version": row["Client Version"],
        "trusted_network": row["Trusted Network"],
        "bytes_rx": row["Bytes Rx"],
        "bytes_tx": row["Bytes Tx"],
        "session_ids": list(row["_session_ids"]),
        "end_date": row["End Date"],
        "track_id": row["Track ID"],
        "sessions": row["Sessions"],
        "attempts": row["Attempts"],
        "last_activity": row["Last Activity"],
        "end_reason": row["End Reason"],
        "parallel_to": [t for t in row["Parallel To"].split(", ") if t],
        "stale_tunnel": row["Stale Tunnel"] == "yes",
        "via_pse": row["Via PSE"] == "yes",
        "probe_public_ip": row["Probe Public IP"],
        "logged_end": row.get("_logged_end"),
        # Site enrichment (only when the feature is enabled).
        **(site_json_fields(row) if "Site Match" in row else {}),
    }


# (track key, report JSON key)
_COMPARED = (("start", "session_start"), ("end", "session_end"), ("duration", "duration"),
             ("main_public_ip", "main_public_ip"), ("main_private_ip", "main_private_ip"),
             ("city", "city"), ("trusted_network", "trusted_network"))


def reconcile(tracks: List[dict], disk_rows: List[dict]) -> List[dict]:
    """Attach report_match/report_row to each track; return disk rows left over.

    Matching is by SessionID overlap (rows produced by another code version or
    a partial on-demand run may have split or merged differently), falling
    back to the start time for legacy reports without session_ids. Report
    rows keep the on-disk JSON shape (session_start, session_end, ...).
    """
    used = set()
    for t in tracks:
        sids = set(t["session_ids"])
        best, best_overlap = None, 0
        for i, r in enumerate(disk_rows):
            r_sids = set(r.get("session_ids") or [])
            overlap = len(sids & r_sids) if r_sids else (
                1 if r.get("session_start") == t["start"] else 0)
            if overlap > best_overlap:
                best, best_overlap = i, overlap
        if best is None:
            t["report_match"], t["report_row"], t["report_diff"] = "not_in_report", None, []
            continue
        used.add(best)
        r = disk_rows[best]
        diff = [tk for tk, rk in _COMPARED if str(r.get(rk) or "") != str(t.get(tk) or "")]
        if r.get("session_ids") and set(r["session_ids"]) != sids:
            diff.append("session_ids")
        t["report_match"] = "exact" if not diff else "changed"
        t["report_row"] = r
        t["report_diff"] = diff
    return [r for i, r in enumerate(disk_rows) if i not in used]


def _report_rows_for(output_dir: str, report_date: str, user: str):
    report_path, report_data = _load_report(output_dir, report_date)
    rows = []
    if report_data:
        rows = [r for r in report_data.get("sessions", [])
                if (r.get("username") or "").lower() == user.lower()]
    report = ({"file": os.path.basename(report_path),
               "generated_at": (report_data or {}).get("generated_at")}
              if report_path else None)
    return report, rows


def _report_only_trace(config, report_date: str, user: str, output_dir: str) -> dict:
    """Raw logs are gone: return what the report says, flagged unverifiable.

    Raises TraceUnavailable when there is not even a report row to show.
    """
    report, rows = _report_rows_for(output_dir, report_date, user)
    if not rows:
        raise TraceUnavailable(
            f"No raw logs and no report rows for {user} on {report_date}.")
    keep = rotate_count()
    purged = datetime.strptime(report_date, "%Y-%m-%d").date() + timedelta(days=keep + 1)
    return {
        "date": report_date, "user": user, "timezone": config.timezone_name,
        "raw_available": False, "sources": [],
        "raw_available_until": purged.strftime("%Y-%m-%d"),
        "scanned_at": datetime.now(config.timezone).strftime("%Y-%m-%dT%H:%M:%S"),
        "scan_ms": 0, "truncated": False, "max_records": 0, "time_source": None,
        "report": report, "tracks": [], "report_only_rows": rows,
        "sessions": [], "merge_decisions": [], "records": [],
    }


def build_trace(config, report_date: str, user: str,
                log_dir: Optional[str] = None,
                output_dir: Optional[str] = None,
                max_records: int = MAX_RECORDS) -> dict:
    tz = config.timezone
    log_dir = log_dir or config.log_dir
    output_dir = output_dir or config.output_dir
    started = time.monotonic()

    paths, _ = find_log_sources(log_dir, report_date)
    if not paths:
        return _report_only_trace(config, report_date, user, output_dir)

    day_start, day_end = day_window_utc(report_date, tz)
    max_ver = config.max_client_version
    user_l = user.lower()

    # --- 1. scan: the user's raw records, in file order ---
    raw: List[dict] = []
    for path in paths:
        hint = file_date_hint(path)
        for line in iter_lines(path):
            if user_l not in line.lower():
                continue
            rec = parse_payload(line)
            if rec is None or (rec.get("Username") or "").lower() != user_l:
                continue
            auth = parse_timestamp(rec.get("TimestampAuthentication", ""))
            raw.append({"rec": rec, "line": line.rstrip("\n"),
                        "time": record_time(line, rec, tz, hint), "auth": auth,
                        "in_day": bool(auth and day_start <= auth < day_end)})

    # The report keeps a record when its own TimestampAuthentication falls on
    # the day. ZPA re-authenticates a long-lived tunnel inside the same
    # SessionID (new TimestampAuthentication, no DISCONNECTED), so one SID
    # can have records of several days: only the in-day ones belong here.
    in_day = {r["rec"].get("SessionID") or "" for r in raw if r["in_day"]}

    # --- 2. per-SessionID view, same first-record semantics as _SessionAcc ---
    sessions: "OrderedDict[str, dict]" = OrderedDict()
    for r in raw:
        rec = r["rec"]
        sid = rec.get("SessionID") or ""
        if sid in in_day and not r["in_day"]:
            continue
        s = sessions.get(sid)
        if s is None:
            s = sessions[sid] = {
                "sid": sid, "auth": parse_timestamp(rec.get("TimestampAuthentication", "")),
                "unauth": None, "records": 0, "client_type": rec.get("ClientType", ""),
                "versions": OrderedDict(), "public_ips": OrderedDict(),
                "private_ips": OrderedDict(), "cities": OrderedDict(),
                "trusted": "", "hostname": "", "payloads": set(),
            }
        s["records"] += 1
        if rec.get("SessionStatus") == "ZPN_STATUS_DISCONNECTED" and s["unauth"] is None:
            s["unauth"] = parse_timestamp(rec.get("TimestampUnAuthentication", ""))
        for key, bucket in (("Version", "versions"), ("PublicIP", "public_ips"),
                            ("PrivateIP", "private_ips"), ("City", "cities")):
            if rec.get(key):
                s[bucket][rec[key]] = None
        s["trusted"] = ", ".join(rec.get("TrustedNetworksNames") or [])
        s["hostname"] = rec.get("Hostname") or s["hostname"]

    # --- 3. rebuild the rows exactly like report_generator ---
    decisions: List[dict] = []
    rows = build_sessions(
        (dict(r["rec"], _t=r["time"]) for r in raw if r["in_day"]),
        tz, max_client_version=max_ver, decisions=decisions,
        trim_stale_end=config.trim_stale_end,
    )
    # Same switch as the report run (config enabled and dashboard option on).
    if getattr(config, "sites_enabled", False) and site_options.enrichment_active(config) and rows:
        catalog, _err = load_current_catalog(config)
        enrich_sessions(rows, catalog, config)
    tracks = []
    sid_track: Dict[str, int] = {}
    for i, row in enumerate(rows, 1):
        t = _row_view(row)
        t["index"] = i
        tracks.append(t)
        for sid in t["session_ids"]:
            sid_track[sid] = i
    for d in decisions:
        d["track"] = sid_track.get(d["sid"])
        d.pop("username", None)
        d.pop("date", None)

    # --- 4. session verdicts ---
    def verdict(s: dict) -> str:
        sid = s["sid"]
        if sid in sid_track:
            return "kept"
        if s["auth"] is None:
            return "excluded: no TimestampAuthentication"
        if sid not in in_day:
            return f"other day: {_fmt_day(s['auth'], tz)}"
        if s["client_type"] != USER_CLIENT_TYPE:
            return f"excluded: ClientType {_short_client(s['client_type'])}"
        if max_ver > 0:
            majors = [_version_major(v) for v in s["versions"]]
            if majors and all(m is not None and m > max_ver for m in majors):
                return f"excluded: version {', '.join(s['versions'])} > {max_ver}"
        if s["unauth"] is not None:
            dur = (s["unauth"] - s["auth"]).total_seconds()
            return f"excluded: auth probe ({dur:.1f}s < 5s)"
        return "excluded"

    session_out = []
    for s in sorted(sessions.values(), key=lambda x: (x["auth"] or day_start, x["sid"])):
        dur = (s["unauth"] - s["auth"]).total_seconds() if s["auth"] and s["unauth"] else None
        versions = list(s["versions"])
        session_out.append({
            "sid": s["sid"], "track": sid_track.get(s["sid"]), "verdict": verdict(s),
            "start": _fmt(s["auth"], tz), "start_day": _fmt_day(s["auth"], tz),
            "end": _fmt(s["unauth"], tz), "duration_s": None if dur is None else round(dur, 1),
            "records": s["records"], "client_type": _short_client(s["client_type"]),
            "version": ", ".join(versions), "mixed_versions": len(versions) > 1,
            "public_ips": list(s["public_ips"]), "private_ips": list(s["private_ips"]),
            "cities": list(s["cities"]), "trusted_network": s["trusted"],
            "hostname": s["hostname"],
        })
    verdicts = {s["sid"]: s["verdict"] for s in session_out}

    # --- 5. per-record assignment (record level, like build_sessions) ---
    records = []
    seen_payloads: Dict[str, set] = {}
    raw.sort(key=lambda r: r["time"] or day_start)
    for n, r in enumerate(raw, 1):
        rec = r["rec"]
        sid = rec.get("SessionID") or ""
        line = r["line"]
        payload = line[line.find("{"):]
        seen = seen_payloads.setdefault(sid, set())
        duplicate = payload in seen
        seen.add(payload)
        track = sid_track.get(sid)
        major = _version_major(rec.get("Version", ""))
        if rec.get("ClientType") != USER_CLIENT_TYPE:
            assignment = f"excluded: ClientType {_short_client(rec.get('ClientType', ''))}"
            track = None
        elif max_ver > 0 and major is not None and major > max_ver:
            assignment = f"excluded: version {rec.get('Version')} > {max_ver}"
            track = None
        elif sid in in_day and not r["in_day"] and r["auth"] is None:
            assignment = "excluded: no TimestampAuthentication"
            track = None
        elif sid in in_day and not r["in_day"]:
            # Same SessionID, authenticated on another day: that day's report.
            assignment = f"other day: {_fmt_day(r['auth'], tz)} (auth {_fmt(r['auth'], tz)})"
            track = None
        elif track is not None:
            assignment = f"track {track}"
        else:
            assignment = verdicts.get(sid, "excluded")
        status = (rec.get("SessionStatus") or "").replace("ZPN_STATUS_", "")
        records.append({
            "n": n, "time": _fmt(r["time"], tz), "day": _fmt_day(r["time"], tz),
            "sid": sid, "status": status,
            "public_ip": rec.get("PublicIP", ""), "private_ip": rec.get("PrivateIP", ""),
            "city": rec.get("City", ""),
            "trusted": ", ".join(rec.get("TrustedNetworksNames") or []),
            "bytes_rx": rec.get("TotalBytesRx", 0), "bytes_tx": rec.get("TotalBytesTx", 0),
            "version": rec.get("Version", ""),
            "client_type": _short_client(rec.get("ClientType", "")),
            "auth": _fmt(parse_timestamp(rec.get("TimestampAuthentication", "")), tz),
            "unauth": _fmt(parse_timestamp(rec.get("TimestampUnAuthentication", "")), tz),
            "assignment": assignment, "track": track, "duplicate": duplicate,
            "raw": line,
        })
    truncated = len(records) > max_records
    if truncated:
        records = records[:max_records]

    # --- 6. reconcile with the on-disk report ---
    report, disk_rows = _report_rows_for(output_dir, report_date, user)
    if not raw and not disk_rows:
        raise TraceUnavailable(
            f"No ZPA records and no report rows for {user} on {report_date}.")
    report_only = reconcile(tracks, disk_rows)
    # Records received after the report ran could not be seen by it.
    generated = None
    if report and report.get("generated_at"):
        try:
            generated = datetime.fromisoformat(report["generated_at"]).replace(tzinfo=tz)
        except ValueError:
            generated = None
    for rec_out, r in zip(records, raw):
        rec_out["late"] = bool(generated and r["time"] and r["time"] > generated)

    keep = rotate_count()
    sources, until = _sources_info(paths, keep)
    return {
        "date": report_date, "user": user, "timezone": config.timezone_name,
        "sources": sources, "raw_available_until": until,
        "scanned_at": datetime.now(tz).strftime("%Y-%m-%dT%H:%M:%S"),
        "scan_ms": int((time.monotonic() - started) * 1000),
        "truncated": truncated, "max_records": max_records,
        "time_source": ("LogTimestamp" if any(r["rec"].get("LogTimestamp") for r in raw[:50])
                        else "syslog receive time"),
        "raw_available": True,
        "report": report,
        "tracks": tracks, "report_only_rows": report_only,
        "sessions": session_out, "merge_decisions": decisions, "records": records,
    }


def _cache_key(config, report_date: str, user: str, log_dir: str) -> tuple:
    paths, _ = find_log_sources(log_dir, report_date)
    stamp = []
    for p in paths:
        try:
            st = os.stat(p)
            if os.path.basename(p) == ACTIVE_LOG:
                # The live file grows every few seconds: a minute of staleness
                # keeps repeated clicks (and the Excel export) on the cache.
                stamp.append((p, int(st.st_mtime) // 60))
            else:
                stamp.append((p, st.st_size, int(st.st_mtime)))
        except OSError:
            pass
    return (report_date, user.lower(), tuple(stamp))


def get_trace(config, report_date: str, user: str, wait_seconds: float = 0) -> dict:
    """Cached, single-flight wrapper around build_trace for the web app."""
    log_dir = config.log_dir
    key = _cache_key(config, report_date, user, log_dir)
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None:
            _CACHE.move_to_end(key)
            return dict(hit, cached=True)
    acquired = (_SCAN_LOCK.acquire(timeout=wait_seconds) if wait_seconds
                else _SCAN_LOCK.acquire(blocking=False))
    if not acquired:
        raise TraceBusy("Another log scan is running. Retry in a few seconds.")
    try:
        result = build_trace(config, report_date, user)
    finally:
        _SCAN_LOCK.release()
    with _CACHE_LOCK:
        _CACHE[key] = result
        while len(_CACHE) > CACHE_ENTRIES:
            _CACHE.popitem(last=False)
    return dict(result, cached=False)


# ---------------------------------------------------------------------------
# Excel export
# ---------------------------------------------------------------------------

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _xl_cell(ws, value):
    """Write-only cell that never turns raw log text into a formula.

    Raw values (Hostname, City, the syslog line...) come from the endpoints:
    a value starting with "=" would otherwise be stored as a formula by
    openpyxl and evaluated by Excel (CSV/formula injection).
    """
    from openpyxl.cell import WriteOnlyCell
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    cell = WriteOnlyCell(ws, value=value)
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        cell.data_type = "s"
    return cell


def scope_trace(trace: dict, track: Optional[int]) -> dict:
    """Restrict a trace to one track (records, sessions, decisions)."""
    if track is None:
        return trace
    sids = set()
    for t in trace["tracks"]:
        if t["index"] == track:
            sids = set(t["session_ids"])
    return dict(
        trace,
        tracks=[t for t in trace["tracks"] if t["index"] == track],
        sessions=[s for s in trace["sessions"] if s["sid"] in sids],
        merge_decisions=[d for d in trace["merge_decisions"] if d["sid"] in sids],
        records=[r for r in trace["records"] if r["sid"] in sids],
    )


RECORD_COLUMNS = [
    ("n", "#"), ("day", "Day"), ("time", "Time"), ("sid", "SessionID"),
    ("status", "Status"), ("assignment", "Assignment"), ("track", "Track"),
    ("duplicate", "Repeat"), ("public_ip", "Public IP"), ("private_ip", "Private IP"),
    ("city", "City"), ("trusted", "Trusted Network"), ("bytes_rx", "Bytes Rx"),
    ("bytes_tx", "Bytes Tx"), ("version", "Version"), ("client_type", "Client"),
    ("auth", "Auth (local)"), ("unauth", "UnAuth (local)"), ("raw", "Raw syslog line"),
]


def trace_to_xlsx(trace: dict, track: Optional[int] = None) -> bytes:
    import io
    from openpyxl import Workbook

    t = scope_trace(trace, track)
    wb = Workbook(write_only=True)

    def sheet(title, headers, rows):
        ws = wb.create_sheet(title)
        ws.append([_xl_cell(ws, h) for h in headers])
        for row in rows:
            ws.append([_xl_cell(ws, v) for v in row])

    scope = f"track {track}" if track is not None else "whole day"
    sheet("Info", ["Field", "Value"], [
        ["User", t["user"]], ["Date", t["date"]], ["Scope", scope],
        ["Timezone", t["timezone"]], ["Record time", t["time_source"]],
        ["Sources", [s["file"] for s in t["sources"]]],
        ["Report on disk", (t["report"] or {}).get("file", "none")],
        ["Report generated at", (t["report"] or {}).get("generated_at", "")],
        ["Scanned at", t["scanned_at"]], ["Truncated", t["truncated"]],
    ])
    sheet("Records", [h for _, h in RECORD_COLUMNS],
          [[r.get(k) for k, _ in RECORD_COLUMNS] for r in t["records"]])
    sheet("Sessions",
          ["SessionID", "Track", "Verdict", "Day", "Start", "End", "Duration (s)", "Records",
           "Client", "Version", "Public IPs", "Private IPs", "Cities", "Trusted Network", "Device"],
          [[s["sid"], s["track"], s["verdict"], s["start_day"], s["start"], s["end"],
            s["duration_s"], s["records"], s["client_type"], s["version"], s["public_ips"],
            s["private_ips"], s["cities"], s["trusted_network"], s["hostname"]]
           for s in t["sessions"]])
    sheet("Tracks",
          ["Track", "Start", "End", "Duration", "Main Public IP", "Other Public IPs",
           "Main Private IP", "Other Private IPs", "City", "Device", "Trusted Network",
           "SessionIDs", "Report match", "Differences"],
          [[x["index"], x["start"], x["end"], x["duration"], x["main_public_ip"],
            x["other_public_ips"], x["main_private_ip"], x["other_private_ips"], x["city"],
            x["device"], x["trusted_network"], x["session_ids"], x.get("report_match"),
            x.get("report_diff", [])] for x in t["tracks"]])
    sheet("Merge decisions", ["SessionID", "Track", "Action", "Rule", "Gap (s)", "Detail"],
          [[d["sid"], d["track"], d["action"], d["rule"], d["gap_s"], d["detail"]]
           for d in t["merge_decisions"]])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
