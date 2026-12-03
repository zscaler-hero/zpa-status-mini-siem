#!/usr/bin/env python3
"""ZPA Status Mini-SIEM — Web Dashboard.

Flask application providing a web interface for browsing ZPA session reports,
searching by username, and downloading Excel files. Protected by basic auth
over HTTPS with a self-signed certificate.
"""

from __future__ import annotations

import errno
import fcntl
import gzip
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, time as dtime, timedelta
from functools import wraps
from zoneinfo import ZoneInfo

import bcrypt
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

import site_catalog
import site_cli
import site_fetch
import site_options
from app_logger import get_logger
from config import Config
from session_parser import REPORT_COLUMNS
from site_enrichment import SITES_SUFFIX, site_labels, site_names_of_json_row

log = get_logger(__name__)

app = Flask(__name__)

# In-process lock prevents two concurrent generations under the same Flask
# worker. The on-disk sentinel below (fcntl.flock) covers cross-process
# collisions with the systemd timer.
_GEN_LOCK = threading.Lock()
_GEN_SENTINEL = ".ondemand-generation.lock"
_GEN_TIMEOUT_SECONDS = 300


def create_app(config_path=None):
    """Configure and return the Flask app."""
    config = Config(config_path)

    app.secret_key = secrets.token_hex(32)
    app.config["ZPA_CONFIG"] = config
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
        minutes=config.dashboard_session_timeout or 30
    )
    # The dashboard is served over HTTPS only: keep the session cookie off
    # plain HTTP, away from JavaScript, and out of cross-site requests.
    app.config["SESSION_COOKIE_SECURE"] = True
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    return app


# --- Security headers ---

_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # Scripts only from our own static files: raw log values rendered by the
    # trace drawer are attacker-influenced (Hostname, City...), so inline
    # script execution is forbidden. Inline style attributes stay allowed.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    ),
}


@app.after_request
def set_security_headers(response):
    """Add security headers to every response, redirects and errors included.

    Vulnerability scanners probe `GET /` and follow the redirect to /login,
    so the headers must be present on the 302 as well as on the page.
    """
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    # Report pages and downloads carry usernames and IPs: never keep them in
    # browser or proxy caches. Assigned, not defaulted: send_file already sets
    # "no-cache", which still lets the browser store the file.
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def inject_feature_flags():
    config = app.config.get("ZPA_CONFIG")
    return {"trace_enabled": bool(config and config.dashboard_enable_log_trace),
            "sites_enabled": bool(config and config.sites_enabled)}


# --- Auth ---


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        # Check session timeout
        last_active = session.get("last_active")
        if last_active:
            config = app.config["ZPA_CONFIG"]
            timeout = config.dashboard_session_timeout
            if timeout > 0:
                last_dt = datetime.fromisoformat(last_active)
                if datetime.now() - last_dt > timedelta(minutes=timeout):
                    session.clear()
                    flash("Session expired. Please log in again.")
                    return redirect(url_for("login"))
        session["last_active"] = datetime.now().isoformat()
        return f(*args, **kwargs)
    return decorated


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        config = app.config["ZPA_CONFIG"]
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if (
            username == config.dashboard_username
            and config.dashboard_password_hash
            and bcrypt.checkpw(
                password.encode(), config.dashboard_password_hash.encode()
            )
        ):
            session["authenticated"] = True
            session["last_active"] = datetime.now().isoformat()
            session.permanent = True
            return redirect(url_for("index"))

        return render_template("login.html", error="Invalid username or password.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --- Report helpers ---


def _get_reports_dir():
    return os.path.abspath(app.config["ZPA_CONFIG"].output_dir)


def _local_now(config) -> datetime:
    """Current time in the configured timezone."""
    return datetime.now(ZoneInfo(config.timezone_name))


def _parse_cutoff(value: str) -> dtime:
    """Parse an 'HH:MM' string into a time. Falls back to 23:45 on bad input."""
    try:
        hh, mm = value.split(":")
        return dtime(int(hh), int(mm))
    except (ValueError, AttributeError):
        return dtime(23, 45)


def _on_demand_block_reason(config) -> str | None:
    """Return a human message if the on-demand button must be blocked, else None."""
    if not config.dashboard_enable_on_demand:
        return "On-demand generation is disabled in config.ini."
    cutoff = _parse_cutoff(config.dashboard_on_demand_cutoff)
    now_local = _local_now(config).time()
    if now_local >= cutoff:
        return (
            f"On-demand generation is paused after {cutoff.strftime('%H:%M')} "
            f"to avoid colliding with the nightly run. Please wait for the "
            f"midnight report."
        )
    return None


def _json_report_path(date_str):
    """Path of the full JSON report of a date, or None."""
    reports_dir = _get_reports_dir()
    # The *.summary.json sidecar matches the same name pattern but has no
    # sessions, and listdir order is arbitrary, so it is skipped explicitly.
    for filename in sorted(os.listdir(reports_dir)):
        if (filename.endswith(".json") and not filename.endswith(".summary.json")
                and date_str in filename):
            return os.path.join(reports_dir, filename)
    return None


def _load_json_report(date_str):
    """Load a JSON report file. Returns dict or None."""
    path = _json_report_path(date_str)
    if path is None:
        return None
    with open(path) as f:
        return json.load(f)


# Gzipped report bodies for /report/<date>/rows, keyed by file identity so a
# regenerated report is never served stale. A 20,000-row day is ~19 MB of
# JSON and ~2.3 MB gzipped; a few entries keep memory bounded.
_ROWS_CACHE_MAX = 4
_ROWS_CACHE: "dict[tuple, bytes]" = {}
_ROWS_CACHE_LOCK = threading.Lock()


def _gzipped_report(path):
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    with _ROWS_CACHE_LOCK:
        body = _ROWS_CACHE.get(key)
    if body is not None:
        return body
    with open(path, "rb") as f:
        body = gzip.compress(f.read(), compresslevel=6)
    with _ROWS_CACHE_LOCK:
        for old in [k for k in _ROWS_CACHE if k[0] == path]:
            del _ROWS_CACHE[old]
        while len(_ROWS_CACHE) >= _ROWS_CACHE_MAX:
            del _ROWS_CACHE[next(iter(_ROWS_CACHE))]
        _ROWS_CACHE[key] = body
    return body


_DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")
_REPORT_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _index_reports_dir():
    """Bucket the reports directory into per-date file maps.

    Returns three dicts keyed by date string (YYYY-MM-DD):
      - summaries: date -> filename of `*.summary.json` (the sidecar)
      - full_jsons: date -> filename of the full report `*.json`
      - csvs: set of dates that also have a standard `.csv` file
      - with_sites: date -> {"xlsx", "csv"} of the enriched variant files

    Single os.listdir call shared by both list and search routes.
    """
    reports_dir = _get_reports_dir()
    summaries = {}
    full_jsons = {}
    csvs = set()
    with_sites = {}
    if not os.path.isdir(reports_dir):
        return reports_dir, summaries, full_jsons, csvs, with_sites
    for fname in os.listdir(reports_dir):
        m = _DATE_RE.search(fname)
        if not m:
            continue
        d = m.group(1)
        if fname.endswith(".summary.json"):
            summaries[d] = fname
        elif fname.endswith(".json"):
            full_jsons[d] = fname
        elif fname.endswith(SITES_SUFFIX + ".xlsx"):
            with_sites.setdefault(d, set()).add("xlsx")
        elif fname.endswith(SITES_SUFFIX + ".csv"):
            with_sites.setdefault(d, set()).add("csv")
        elif fname.endswith(".csv"):
            csvs.add(d)
    return reports_dir, summaries, full_jsons, csvs, with_sites


def _list_available_reports():
    """List all available report dates with session counts.

    Reads the sidecar `{date}.summary.json` (a few KB per report) instead of
    parsing the full report JSON (which can be hundreds of MB at scale). When
    a sidecar is missing (legacy reports generated before this feature) the
    code falls back to loading the full JSON for that date only — running
    `zpa-siem-ctl reindex` materialises the missing sidecars.
    """
    reports_dir, summaries, full_jsons, csvs, with_sites = _index_reports_dir()
    if not reports_dir or (not summaries and not full_jsons):
        return []

    reports = []
    for d in sorted(set(summaries) | set(full_jsons), reverse=True):
        session_count = 0
        has_csv = d in csvs
        if d in summaries:
            try:
                with open(os.path.join(reports_dir, summaries[d])) as f:
                    s = json.load(f)
                session_count = s.get("session_count", 0)
                has_csv = s.get("has_csv", has_csv)
            except (json.JSONDecodeError, OSError):
                pass  # fall through to full JSON below
        if session_count == 0 and d in full_jsons:
            try:
                with open(os.path.join(reports_dir, full_jsons[d])) as f:
                    data = json.load(f)
                session_count = len(data.get("sessions", []))
            except (json.JSONDecodeError, OSError):
                session_count = 0
        reports.append({"date": d, "session_count": session_count, "has_csv": has_csv,
                        "sites_files": with_sites.get(d, set())})
    return reports


# --- Routes ---


@app.route("/")
@login_required
def index():
    config = app.config["ZPA_CONFIG"]
    reports = _list_available_reports()
    today = _local_now(config).strftime("%Y-%m-%d")

    today_sessions = None
    today_date = None
    for r in reports:
        if r["date"] == today:
            data = _load_json_report(today)
            if data:
                today_sessions = data.get("sessions", [])
                today_date = today
            break

    return render_template(
        "report_list.html",
        sites_banner=_sites_banner(config),
        sites_options=site_options.get(config) if config.sites_enabled else None,
        reports=reports,
        today_sessions=today_sessions,
        today_date=today_date,
        today_str=today,
        on_demand_enabled=config.dashboard_enable_on_demand,
        on_demand_blocked_reason=_on_demand_block_reason(config),
    )


def _sites_banner(config):
    """Short warning for the index when the catalog needs attention, else None."""
    if not config.sites_enabled:
        return None
    d = site_cli.status_dict(config)
    last = d["attempts"][0] if d["attempts"] else None
    if d["state"] == "missing":
        return "No site catalog loaded yet: the Site columns of new reports are empty."
    if d["state"] == "stale":
        return (f"The site catalog was last refreshed {d['age_days']:.0f} days ago "
                f"(limit {d['max_age_days']}).")
    if last and last.get("outcome") in ("rejected", "failed"):
        return (f"Last catalog update {last['outcome']} ({last.get('reason') or 'unknown'}): "
                "the previous catalog is still in use.")
    return None


@app.route("/sites")
@login_required
def sites():
    config = app.config["ZPA_CONFIG"]
    if not config.sites_enabled:
        abort(404)
    status = site_cli.status_dict(config, attempts_limit=30)
    catalog, err = site_catalog.load_current(config)
    quality, counts = [], {}
    if catalog is not None:
        counts = catalog.quality_counts()
        quality = [q.to_dict() for q in catalog.quality]
    return render_template(
        "sites.html",
        status=status,
        catalog=catalog,
        catalog_error=err if err != "missing" else "",
        history=site_fetch.history(config),
        config_retention=config.sites_archive_retention_days,
        quality=quality,
        quality_counts=[(c, site_catalog.QUALITY_LABELS.get(c, c), counts[c])
                        for c in site_catalog.QUALITY_CATEGORIES if counts.get(c)],
        options=site_options.get(config),
        share_enabled=config.share_enabled,
        share_format=config.share_format,
    )


@app.route("/sites/options", methods=["POST"])
@login_required
def sites_options():
    """Enrichment switch and report variant for the share (sites/options.json)."""
    config = app.config["ZPA_CONFIG"]
    if not config.sites_enabled:
        abort(404)
    enrich = request.form.get("enrich")
    share = request.form.get("share_report")
    if enrich not in (None, "on", "off") or share not in (None, "standard", "sites"):
        abort(400)
    try:
        new = site_options.set_options(
            config, by=f"dashboard:{config.dashboard_username}",
            enrich=None if enrich is None else enrich == "on", share_report=share)
    except OSError as exc:
        log.error("event=sites_options_failed error=%s", exc)
        flash(f"Could not save the options: {exc}")
        return redirect(url_for("sites"))
    log.info("event=sites_options_changed by=dashboard client=%s enrich=%s share_report=%s",
             request.remote_addr, new["enrich"], new["share_report"])
    flash("Saved. It applies from the next report run (nightly, regen or "
          "\"Generate today's report now\").", "success")
    return redirect(url_for("sites"))


@app.route("/report/generate-today", methods=["POST"])
@login_required
def generate_today():
    config = app.config["ZPA_CONFIG"]

    blocked = _on_demand_block_reason(config)
    if blocked:
        flash(blocked)
        log.info("event=ondemand_blocked reason=%s", blocked)
        return redirect(url_for("index"))

    today = _local_now(config).strftime("%Y-%m-%d")

    # In-process lock: never block the request thread waiting for it.
    if not _GEN_LOCK.acquire(blocking=False):
        flash("A report generation is already in progress. Please wait and reload.")
        log.info("event=ondemand_skipped reason=in_process_lock_busy date=%s", today)
        return redirect(url_for("index"))

    sentinel_path = os.path.join(_get_reports_dir(), _GEN_SENTINEL)
    sentinel_fd = None
    try:
        try:
            os.makedirs(_get_reports_dir(), exist_ok=True)
            sentinel_fd = os.open(
                sentinel_path, os.O_RDWR | os.O_CREAT, 0o644
            )
            fcntl.flock(sentinel_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                flash(
                    "Another report generation is already running on this server "
                    "(possibly the scheduled job). Please retry shortly."
                )
                log.info(
                    "event=ondemand_skipped reason=file_lock_busy date=%s", today
                )
            else:
                flash(f"Could not acquire generation lock: {exc}")
                log.error(
                    "event=ondemand_failed reason=lock_error date=%s error=%s",
                    today, exc,
                )
            if sentinel_fd is not None:
                os.close(sentinel_fd)
                sentinel_fd = None
            return redirect(url_for("index"))

        script_dir = os.path.dirname(os.path.abspath(__file__))
        generator = os.path.join(script_dir, "report_generator.py")
        if not os.path.exists(generator):
            flash(f"report_generator.py not found at {generator}.")
            log.error("event=ondemand_failed reason=generator_missing path=%s", generator)
            return redirect(url_for("index"))

        cmd = [
            sys.executable, generator,
            "--date", today,
            "--log-dir", config.log_dir,
            "--output-dir", config.output_dir,
            "--no-upload",
        ]
        if config.path:
            cmd += ["--config", config.path]

        log.info("event=ondemand_started date=%s", today)
        started = time.monotonic()
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=_GEN_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            duration_ms = int((time.monotonic() - started) * 1000)
            flash(
                f"Generation timed out after {_GEN_TIMEOUT_SECONDS // 60} minutes. "
                f"Check /var/log/zpa-siem/app.log for details."
            )
            log.error(
                "event=ondemand_failed reason=timeout date=%s duration_ms=%d",
                today, duration_ms,
            )
            return redirect(url_for("index"))

        duration_ms = int((time.monotonic() - started) * 1000)

        if result.returncode == 0:
            data = _load_json_report(today)
            session_count = len(data.get("sessions", [])) if data else 0
            if session_count:
                flash(f"Today's report regenerated ({session_count} sessions).", "success")
            else:
                flash(
                    "No user sessions recorded for today yet. The report is empty; "
                    "please retry later."
                )
            log.info(
                "event=ondemand_complete date=%s sessions=%d duration_ms=%d",
                today, session_count, duration_ms,
            )
        else:
            tail = (result.stderr or result.stdout or "").strip().splitlines()[-3:]
            detail = " | ".join(tail) if tail else f"exit code {result.returncode}"
            flash(f"Generation failed: {detail}")
            log.error(
                "event=ondemand_failed reason=nonzero_exit date=%s exit=%d "
                "duration_ms=%d detail=%s",
                today, result.returncode, duration_ms, detail,
            )

        return redirect(url_for("index"))
    finally:
        if sentinel_fd is not None:
            try:
                fcntl.flock(sentinel_fd, fcntl.LOCK_UN)
            finally:
                os.close(sentinel_fd)
        _GEN_LOCK.release()


@app.route("/report/<date>")
@login_required
def report(date):
    # The page is a light shell: the rows come from /report/<date>/rows and
    # are drawn by static/report_table.js (only the visible ones), so a day of
    # 20,000 sessions no longer means ~30 MB of HTML and 500,000 table cells.
    if not _REPORT_DATE_RE.fullmatch(date) or _json_report_path(date) is None:
        flash(f"Report not found for {date}.")
        return redirect(url_for("index"))

    reports_dir = _get_reports_dir()
    names = [f for f in os.listdir(reports_dir) if date in f]
    has_csv = any(f.endswith(".csv") and not f.endswith(SITES_SUFFIX + ".csv") for f in names)
    sites_files = {ext for ext in ("xlsx", "csv")
                   if any(f.endswith(f"{SITES_SUFFIX}.{ext}") for f in names)}

    return render_template(
        "report.html",
        date=date,
        has_csv=has_csv,
        sites_files=sites_files,
        site_labels=site_labels(app.config["ZPA_CONFIG"], REPORT_COLUMNS),
    )


@app.route("/report/<date>/rows")
@login_required
def report_rows(date):
    """The day's JSON report, gzipped when the browser accepts it."""
    path = _json_report_path(date) if _REPORT_DATE_RE.fullmatch(date) else None
    if path is None:
        abort(404)
    if "gzip" in request.headers.get("Accept-Encoding", "").lower():
        resp = app.response_class(_gzipped_report(path), mimetype="application/json")
        resp.headers["Content-Encoding"] = "gzip"
    else:
        resp = send_file(path, mimetype="application/json")
    resp.headers["Vary"] = "Accept-Encoding"
    return resp


@app.route("/report/<date>/download")
@login_required
def download(date):
    return _download_report(date, ".xlsx")


@app.route("/report/<date>/download/csv")
@login_required
def download_csv(date):
    return _download_report(date, ".csv")


@app.route("/report/<date>/download/sites")
@login_required
def download_sites(date):
    return _download_report(date, ".xlsx", with_sites=True)


@app.route("/report/<date>/download/sites/csv")
@login_required
def download_sites_csv(date):
    return _download_report(date, ".csv", with_sites=True)


def _download_report(date, ext, with_sites=False):
    reports_dir = _get_reports_dir()
    for filename in os.listdir(reports_dir):
        if date not in filename or not filename.endswith(ext):
            continue
        if filename.endswith(SITES_SUFFIX + ext) != with_sites:
            continue
        return send_file(
            os.path.join(reports_dir, filename),
            as_attachment=True,
            download_name=filename,
        )
    label = "CSV" if ext == ".csv" else "Excel"
    if with_sites:
        label += " with sites"
    flash(f"{label} file not found for {date}.")
    return redirect(url_for("index"))


_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _trace_request(date):
    """Validate a trace request and run (or reuse) the scan.

    Returns (trace, None) or (None, error_response).
    """
    config = app.config["ZPA_CONFIG"]
    if not config.dashboard_enable_log_trace:
        return None, (jsonify(error="disabled",
                              message="The log trace is disabled in config.ini."), 403)
    user = request.args.get("user", "").strip()
    # Printable only: the value is written to app.log (no forged log lines).
    if (not _DATE_ONLY_RE.match(date) or not user or len(user) > 256
            or not user.isprintable()):
        return None, (jsonify(error="bad_request", message="Invalid date or user."), 400)
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        return None, (jsonify(error="bad_request", message="Invalid date."), 400)

    # Lazy import: keeps dashboard startup independent from the trace code.
    import log_trace

    log.info("event=trace_view date=%s user=%s client=%s path=%s",
             date, user, request.remote_addr, request.path)
    try:
        data = log_trace.get_trace(config, date, user)
    except log_trace.TraceUnavailable as exc:
        return None, (jsonify(error="raw_unavailable", message=str(exc)), 404)
    except log_trace.TraceBusy as exc:
        resp = jsonify(error="busy", message=str(exc))
        resp.status_code = 503
        resp.headers["Retry-After"] = "5"
        return None, resp
    except Exception:  # details stay in app.log; the drawer gets an id to quote
        request_id = secrets.token_hex(4)
        log.exception("event=trace_failed date=%s user=%s request_id=%s",
                      date, user, request_id)
        return None, (jsonify(error="failed", request_id=request_id,
                              message="The trace could not be built."), 500)
    log.info("event=trace_done date=%s user=%s records=%d scan_ms=%d cached=%s",
             date, user, len(data["records"]), data["scan_ms"], data["cached"])
    return data, None


@app.route("/report/<date>/trace")
@login_required
def trace(date):
    """JSON: every raw record of a user on `date` and the report row it built.

    Backs the log trace drawer. Scans the raw syslog files on demand (single
    flight, cached), so it only works while logrotate still keeps that day.
    """
    data, err = _trace_request(date)
    return err if err is not None else jsonify(data)


@app.route("/report/<date>/trace.xlsx")
@login_required
def trace_xlsx(date):
    """Excel export of the trace (Records, Sessions, Tracks, Merge decisions),
    for the whole day or one track (?track=N)."""
    data, err = _trace_request(date)
    if err is not None:
        return err
    import io
    import log_trace

    track = request.args.get("track", "")
    track_n = int(track) if track.isdigit() else None
    body = log_trace.trace_to_xlsx(data, track_n)
    safe_user = re.sub(r"[^A-Za-z0-9._@-]", "_", data["user"])[:80]
    scope = f"-track{track_n}" if track_n is not None else ""
    return send_file(
        io.BytesIO(body), as_attachment=True,
        download_name=f"zpa-trace-{date}-{safe_user}{scope}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


_SEARCH_MAX_LEN = 256
# An Excel export of 100,000 rows takes ~40 s and holds the worker; past this
# only the CSV (fast, same content) is offered.
EXPORT_XLSX_MAX_ROWS = 50000


def _search_params():
    query = request.args.get("q", "").strip()
    by = "site" if request.args.get("by") == "site" else "user"
    return query, by


def _search_sessions(query, by):
    """JSON report rows matching `query` on every report day, newest first."""
    q_lower = query.lower()
    index_key = "site_names" if by == "site" else "usernames"

    def row_matches(sess):
        if by == "user":
            return q_lower in sess.get("username", "").lower()
        names = [sess.get("site") or ""] + site_names_of_json_row(sess)
        return any(q_lower in n.lower() for n in names if n)

    reports_dir, summaries, full_jsons, _, _ = _index_reports_dir()
    results = []

    if reports_dir:
        for d in sorted(set(summaries) | set(full_jsons), reverse=True):
            # When a sidecar exists, use its usernames index to skip dates
            # that cannot match — avoids loading the full JSON for those.
            if d in summaries:
                try:
                    with open(os.path.join(reports_dir, summaries[d])) as f:
                        s = json.load(f)
                except (json.JSONDecodeError, OSError):
                    s = None
                # A sidecar without the index key (older reports, site
                # enrichment off) cannot exclude the date: open the JSON.
                if s is not None and index_key in s and not any(
                    q_lower in u.lower() for u in s.get(index_key, [])
                ):
                    continue
            if d not in full_jsons:
                continue
            try:
                with open(os.path.join(reports_dir, full_jsons[d])) as f:
                    data = json.load(f)
            except (json.JSONDecodeError, OSError):
                continue
            for sess in data.get("sessions", []):
                if row_matches(sess):
                    results.append(sess)

    results.sort(key=lambda s: (s.get("date", ""), s.get("session_start", "")), reverse=True)
    return results


@app.route("/search")
@login_required
def search():
    query, by = _search_params()
    if len(query) > _SEARCH_MAX_LEN:
        flash(f"The search text is limited to {_SEARCH_MAX_LEN} characters.")
        query = ""
    if not query:
        return render_template("search.html", query=None, results=None, by=by,
                               max_len=_SEARCH_MAX_LEN)
    results = _search_sessions(query, by)
    return render_template("search.html", query=query, results=results, by=by,
                           has_sites=any("site_match" in r for r in results),
                           max_len=_SEARCH_MAX_LEN, xlsx_max_rows=EXPORT_XLSX_MAX_ROWS)


_EXPORT_MIMETYPES = {
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv",
}


@app.route("/search/export")
@login_required
def search_export():
    """The search results as one of the four report files (Excel, CSV, and
    their `+ sites` variant), written by the daily report's own writers."""
    query, by = _search_params()
    fmt = request.args.get("format", "xlsx")
    with_sites = request.args.get("sites") == "1"
    if not query or len(query) > _SEARCH_MAX_LEN or fmt not in _EXPORT_MIMETYPES:
        abort(400)

    # Lazy import: the generator pulls in openpyxl and the catalog code.
    import io
    import tempfile
    from report_generator import (generate_csv, generate_excel, json_row_to_session)
    from site_enrichment import SITE_COLUMNS

    results = _search_sessions(query, by)
    if with_sites and not any("site_match" in r for r in results):
        abort(404)
    if fmt == "xlsx" and len(results) > EXPORT_XLSX_MAX_ROWS:
        flash(f"{len(results)} sessions: the Excel export is limited to "
              f"{EXPORT_XLSX_MAX_ROWS} rows. Use the CSV export or a narrower search.")
        return redirect(url_for("search", q=query, by=by))
    rows = [json_row_to_session(r) for r in results]
    columns = headers = None
    if with_sites:
        labels = site_labels(app.config["ZPA_CONFIG"], REPORT_COLUMNS)
        columns = REPORT_COLUMNS + SITE_COLUMNS
        headers = REPORT_COLUMNS + [labels[c] for c in SITE_COLUMNS]

    safe_q = re.sub(r"[^A-Za-z0-9._@-]", "_", query)[:80]
    name = f"zpa-search-{by}-{safe_q}{SITES_SUFFIX if with_sites else ''}.{fmt}"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, name)
        writer = generate_excel if fmt == "xlsx" else generate_csv
        writer(rows, path, columns, headers)
        with open(path, "rb") as f:
            body = f.read()
    log.info("event=search_export by=%s query=%r format=%s sites=%s rows=%d client=%s",
             by, query, fmt, with_sites, len(rows), request.remote_addr)
    return send_file(io.BytesIO(body), as_attachment=True, download_name=name,
                     mimetype=_EXPORT_MIMETYPES[fmt])


# --- Main ---


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="ZPA Mini-SIEM Web Dashboard")
    parser.add_argument("--config", default=None, help="Path to config.ini")
    args = parser.parse_args()

    create_app(args.config)
    config = app.config["ZPA_CONFIG"]

    ssl_ctx = None
    cert_dir = os.path.join(os.path.dirname(config.path), "certs")
    cert_file = os.path.join(cert_dir, "cert.pem")
    key_file = os.path.join(cert_dir, "key.pem")
    if os.path.exists(cert_file) and os.path.exists(key_file):
        ssl_ctx = (cert_file, key_file)

    app.run(
        host="0.0.0.0",
        port=config.dashboard_port,
        ssl_context=ssl_ctx,
    )
