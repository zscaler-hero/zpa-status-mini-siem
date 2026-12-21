"""ZPA log parsing and session consolidation.

Parses ZPA syslog files, extracts user sessions, filters auth probes,
and merges consecutive sessions caused by ZPA SessionID rotation.

The pipeline is streaming end-to-end: log files are read line-by-line,
non-user records are skipped before json.loads, and the per-session state
is kept in a slim accumulator (`_SessionAcc` with __slots__) keyed by
SessionID. This keeps peak RAM proportional to the number of distinct
sessions (~tens of thousands), not the number of raw events (~millions).
"""

import bisect
import gzip
import ipaddress
import json
import re
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from typing import Iterable, Iterator, Optional
from zoneinfo import ZoneInfo

MIN_SESSION_DURATION_SECONDS = 5
SESSION_MERGE_GAP_SECONDS = 60
USER_CLIENT_TYPE = "zpn_client_type_zapp"
# Substring searched on the raw line before json.loads. If absent, the line
# is dropped without ever allocating a Python dict. Reflects the canonical
# ZPA payload shape "<key>": "<value>".
_ZAPP_MARKER = '"ClientType": "zpn_client_type_zapp"'
_ZAPP_MARKER_COMPACT = '"ClientType":"zpn_client_type_zapp"'

# Connection attempt ("flap"): the client authenticates and loses the tunnel
# before the first 240 s heartbeat. Only the AUTHENTICATED/DISCONNECTED pair
# is logged and Rx stays at the control-plane handshake (~24 KB).
ATTEMPT_MAX_RECORDS = 2
ATTEMPT_MAX_SECONDS = 240
ATTEMPT_MAX_BYTES_RX = 50_000
# Consecutive attempts from the same uplink within this gap share one row.
ATTEMPT_BURST_GAP_SECONDS = 1200
# A closed track whose Rx stopped this long before the DISCONNECTED was
# ended by the broker's dead-peer timeout (4 missed heartbeats ~ 16 min),
# not by the user: the logged end overstates the activity.
TIMEOUT_IDLE_SECONDS = 600
# Below one heartbeat interval the idle time is not measurable.
HEARTBEAT_SECONDS = 240
# A sub-5 s probe this close before a session on the same Private IP carries
# the real egress Public IP and City of a session routed via a Private
# Service Edge (whose PublicIP is the client's LAN address).
PROBE_GEO_WINDOW_SECONDS = 15
# A session filtered by max_client_version (Service Edge version, 26.x)
# starting this close to a kept session on the same Private IP is its
# Private Service Edge leg.
PSE_TWIN_WINDOW_SECONDS = 5

# Columns of the first report version, unchanged and in the same order.
# Downstream loaders that read by position keep working: the columns added
# later are appended after these.
LEGACY_REPORT_COLUMNS = [
    "Username",
    "Date",
    "Session Start",
    "Session End",
    "Duration",
    "Main Public IP",
    "Other Public IPs",
    "Main Private IP",
    "Other Private IPs",
    "City",
    "Country",
    "Device",
    "Platform",
    "Client Version",
    "Trusted Network",
    "Bytes Rx",
    "Bytes Tx",
]

REPORT_COLUMNS = LEGACY_REPORT_COLUMNS + [
    "End Date",         # date of Session End (differs from Date past midnight)
    "Track ID",         # first SessionID of the row: unique key per row
    "Sessions",         # SessionIDs merged into the row
    "Attempts",         # of which connection attempts (see ATTEMPT_*)
    "Last Activity",    # last time Bytes Rx grew
    "End Reason",       # disconnect / timeout (idle N min) / attempts / in corso
    "Parallel To",      # Track IDs of the user's rows overlapping in time
    "Stale Tunnel",     # "yes": timed-out row left behind by a newer or still active row
    "Via PSE",          # "yes": a Private Service Edge leg was seen for the row
    "Probe Public IP",  # egress Public IP taken from the probe (PSE rows only)
]


def _is_public_ip(ip_str: str) -> bool:
    """True if ip_str is a public-routable address (excludes RFC1918, loopback,
    link-local, CGNAT, multicast, and other reserved ranges)."""
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def parse_log_line(line: str) -> Optional[dict]:
    """Extract JSON payload from a syslog line."""
    idx = line.find("{")
    if idx == -1:
        return None
    try:
        return json.loads(line[idx:])
    except (json.JSONDecodeError, ValueError):
        return None


def iter_log_records(path: str) -> Iterator[dict]:
    """Yield parsed JSON records from a log file (plain or gzipped).

    Lines that do not contain the user-session client type marker are dropped
    before json.loads, avoiding the dict allocation entirely. ZPA emits the
    marker in two equivalent shapes ("ClientType": "..." and "ClientType":"...")
    depending on the template; both are recognised.

    UTF-8 with errors="replace" matches the legacy parse_log_file behaviour —
    ZPA writes literal multi-byte sequences (e.g. "Forlì") rather than \\uXXXX
    escapes, so a non-UTF-8 codec would mojibake the City/Username fields.
    """
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, mode="rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if _ZAPP_MARKER not in line and _ZAPP_MARKER_COMPACT not in line:
                continue
            idx = line.find("{")
            if idx == -1:
                continue
            try:
                rec = json.loads(line[idx:])
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(rec, dict):
                # Syslog prefix: the receive time when the template has no
                # LogTimestamp (parsed lazily, only when Bytes Rx grows).
                rec["_recv"] = line[:idx]
                yield rec


def parse_log_file(path: str) -> list:
    """Read a log file (plain or gzipped) and return all valid JSON records.

    Legacy entry point kept for backward compatibility. Materialises the full
    record list — use `iter_log_records` for new code to stay memory-bounded.
    Unlike `iter_log_records`, this function does NOT pre-filter by ClientType:
    it returns every JSON-parseable line, matching the historical behaviour.
    """
    records = []
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, mode="rt", errors="replace") as f:
        for line in f:
            rec = parse_log_line(line)
            if rec:
                records.append(rec)
    return records


def parse_timestamp(ts: str) -> Optional[datetime]:
    """Parse ISO timestamp from ZPA log."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


_SYSLOG_PREFIX_RE = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def parse_log_timestamp(value: str) -> Optional[datetime]:
    """Parse the ZPA LogTimestamp field ("Tue Mar 31 16:33:42 2026", UTC)."""
    if not value:
        return None
    try:
        return datetime.strptime(value, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_syslog_prefix(line: str, tz: ZoneInfo, hint: date) -> Optional[datetime]:
    """Receive time from the rsyslog prefix ("Apr 20 00:00:02 host ...").

    rsyslog writes it in the server's local time without a year: we assume
    the server runs in the configured timezone and take the year from `hint`
    (a date close to the record), stepping across New Year when needed.
    """
    m = _SYSLOG_PREFIX_RE.match(line)
    if not m or m.group(1) not in _MONTHS:
        return None
    try:
        dt = datetime(hint.year, _MONTHS[m.group(1)], int(m.group(2)),
                      int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=tz)
    except ValueError:
        return None
    if dt.date() > hint + timedelta(days=2):
        dt = dt.replace(year=hint.year - 1)
    elif dt.date() < hint - timedelta(days=300):
        dt = dt.replace(year=hint.year + 1)
    return dt


def _record_time(rec: dict, tz: Optional[ZoneInfo], hint: date) -> Optional[datetime]:
    """When a record was emitted: a precomputed `_t`, else LogTimestamp, else
    the syslog prefix that iter_log_records keeps in `_recv`."""
    t = rec.get("_t")
    if t is not None:
        return t
    t = parse_log_timestamp(rec.get("LogTimestamp", ""))
    if t is not None:
        return t
    prefix = rec.get("_recv")
    if prefix and tz is not None:
        return parse_syslog_prefix(prefix, tz, hint)
    return None


def day_window_utc(report_date: str, tz: ZoneInfo) -> "tuple[datetime, datetime]":
    """[start, end) in UTC of the local calendar day `report_date` (YYYY-MM-DD).

    Both bounds are local midnights, so the window is 23h or 25h long on DST
    change days instead of a fixed 24h (a fixed 24h window drops the last
    hour of the 25h day and counts the first hour of the next day twice).
    """
    d = datetime.strptime(report_date, "%Y-%m-%d").date()
    start = datetime(d.year, d.month, d.day, tzinfo=tz)
    nxt = d + timedelta(days=1)
    end = datetime(nxt.year, nxt.month, nxt.day, tzinfo=tz)
    return start.astimezone(ZoneInfo("UTC")), end.astimezone(ZoneInfo("UTC"))


def _version_major(version: str) -> Optional[int]:
    """Extract the major version number from a version string like '4.7.168.xxx'."""
    if not version:
        return None
    try:
        return int(version.split(".")[0])
    except (ValueError, IndexError):
        return None


class _SessionAcc:
    """Per-SessionID accumulator. Replaces the old list-of-raw-records group-by.

    Memory: a few hundred bytes per session vs ~4 KB per raw event. With
    ~50k distinct SessionIDs per day, the whole state fits in tens of MB.

    Semantics replicate the historical build_sessions logic exactly:
      - `first_*` snapshot taken from the first record ever seen for the SID
        (the original `first = events[0]`).
      - `last_*` updated on every record while the session is not frozen.
      - When the first ZPN_STATUS_DISCONNECTED arrives, `unauth_ts` is set,
        `last_*` is overwritten with that record's fields, and `frozen` is
        marked True — further records for this SID are ignored (the original
        loop used `break` after finding the first DISCONNECTED).
      - `n_records` counts the records applied (attempt detection) and
        `last_activity` is the time of the last record where Bytes Rx grew
        (Tx grows by ~4 KB per heartbeat even towards a dead client, so it
        says nothing about activity).
    """

    __slots__ = (
        "username",
        "first_auth_ts",
        "frozen",
        "unauth_ts",
        "last_pub",
        "last_priv",
        "last_city",
        "last_country",
        "last_device",
        "last_platform",
        "last_version",
        "last_trusted",
        "last_bytes_rx",
        "last_bytes_tx",
        "n_records",
        "last_activity",
    )

    def __init__(self, rec: dict, auth_ts: datetime, tz: Optional[ZoneInfo] = None):
        self.username = rec.get("Username", "")
        self.first_auth_ts = auth_ts
        self.frozen = False
        self.unauth_ts: Optional[datetime] = None
        self.n_records = 0
        self.last_activity = auth_ts
        self.last_bytes_rx = 0
        # Funnel the first record through ingest() so the DISCONNECTED-handling
        # path is unified. Otherwise a SessionID whose only record is a stray
        # DISCONNECTED would slip through as "In corso", whereas the legacy
        # code treats it as a sub-second session and discards it via the
        # MIN_SESSION_DURATION filter.
        self.ingest(rec, tz)

    def _update_last(self, rec: dict) -> None:
        self.last_pub = rec.get("PublicIP", "")
        self.last_priv = rec.get("PrivateIP", "")
        self.last_city = rec.get("City", "")
        self.last_country = rec.get("CountryCode", "")
        self.last_device = rec.get("Hostname", "")
        self.last_platform = rec.get("Platform", "")
        self.last_version = rec.get("Version", "")
        self.last_trusted = rec.get("TrustedNetworksNames", [])
        self.last_bytes_rx = rec.get("TotalBytesRx", 0)
        self.last_bytes_tx = rec.get("TotalBytesTx", 0)

    def ingest(self, rec: dict, tz: Optional[ZoneInfo] = None) -> None:
        """Apply one more record to this accumulator."""
        if self.frozen:
            return
        self.n_records += 1
        prev_rx = self.last_bytes_rx
        if rec.get("SessionStatus") == "ZPN_STATUS_DISCONNECTED":
            unauth = parse_timestamp(rec.get("TimestampUnAuthentication", ""))
            self.unauth_ts = unauth
            self._update_last(rec)
            self.frozen = True
            if unauth is not None and self._rx_grew(prev_rx):
                self._touch(unauth)
        else:
            self._update_last(rec)
            if self._rx_grew(prev_rx):
                hint = (self.first_auth_ts.astimezone(tz).date() if tz is not None
                        else self.first_auth_ts.date())
                t = _record_time(rec, tz, hint)
                if t is not None:
                    self._touch(t)

    def _rx_grew(self, prev_rx) -> bool:
        try:
            return self.last_bytes_rx > prev_rx
        except TypeError:
            return False

    def _touch(self, t: datetime) -> None:
        if t > self.last_activity:
            self.last_activity = t


def _emit_row(sid: str, acc: _SessionAcc, tz: ZoneInfo) -> Optional[dict]:
    """Build the session-row dict (pre-merge, pre-finalize) from an accumulator.

    Returns None for sessions that should be discarded (e.g. duration below
    the auth-probe threshold).
    """
    auth_local = acc.first_auth_ts.astimezone(tz)
    duration_sec = None

    if acc.unauth_ts:
        duration_sec = (acc.unauth_ts - acc.first_auth_ts).total_seconds()
        if duration_sec < MIN_SESSION_DURATION_SECONDS:
            return None
        duration_str = format_duration(duration_sec)
        unauth_local = acc.unauth_ts.astimezone(tz)
        end_str = unauth_local.strftime("%H:%M:%S")
    else:
        duration_str = "In corso"
        end_str = "In corso"
        unauth_local = None

    trusted_str = ", ".join(acc.last_trusted) if acc.last_trusted else ""

    attempt = (
        duration_sec is not None
        and acc.n_records <= ATTEMPT_MAX_RECORDS
        and duration_sec < ATTEMPT_MAX_SECONDS
        and isinstance(acc.last_bytes_rx, (int, float))
        and acc.last_bytes_rx < ATTEMPT_MAX_BYTES_RX
    )

    version = acc.last_version
    parts = version.split(".")
    if len(parts) > 4:
        version = ".".join(parts[:4])

    return {
        "Username": acc.username,
        "Date": auth_local.strftime("%Y-%m-%d"),
        "Session Start": auth_local.strftime("%H:%M:%S"),
        "Session End": end_str,
        "Duration": duration_str,
        "Public IP": acc.last_pub,
        "Private IP": acc.last_priv,
        "City": acc.last_city,
        "Country": acc.last_country,
        "Device": acc.last_device,
        "Platform": acc.last_platform,
        "Client Version": version,
        "Trusted Network": trusted_str,
        "Bytes Rx": acc.last_bytes_rx,
        "Bytes Tx": acc.last_bytes_tx,
        "_start_dt": auth_local,
        "_end_dt": unauth_local,
        "_session_ids": [sid],
        "_ip_history": [(auth_local, unauth_local, acc.last_pub, acc.last_priv,
                         acc.last_city, acc.last_country)],
        "_last_act": acc.last_activity.astimezone(tz),
        "_n_attempts": 1 if attempt else 0,
        "_probe": None,
        "_via_pse": False,
    }


def build_sessions(records: Iterable[dict], tz: ZoneInfo,
                   max_client_version: int = 0,
                   decisions: Optional[list] = None,
                   trim_stale_end: bool = False) -> list:
    """Stream-consume `records` and build consolidated session rows.

    `records` is any iterable of parsed log records (list, generator, chain).
    The function never materialises the input — peak RAM is proportional to
    the number of distinct SessionIDs, not the total record count.

    Filters:
    - Only zpn_client_type_zapp (real user sessions)
    - Discards client versions with major > max_client_version (if set)
    - Discards sessions < 5 seconds (auth probes)

    Timestamps are converted from UTC to the given timezone for display.
    `decisions` (optional list) collects the merge decisions, see
    merge_sessions. `trim_stale_end` moves the end of a stale tunnel (see
    _annotate_tracks) to its last activity; the logged end is kept in
    `_logged_end`.

    Probes and sessions dropped by the version filter are not reported, but
    are remembered (a few fields each) to enrich the kept sessions: see
    _annotate_paths.
    """
    state: "dict[str, _SessionAcc]" = {}
    twins: "dict[str, tuple]" = {}

    for rec in records:
        if rec.get("ClientType") != USER_CLIENT_TYPE:
            continue
        if max_client_version > 0:
            major = _version_major(rec.get("Version", ""))
            if major is not None and major > max_client_version:
                tsid = rec.get("SessionID")
                if tsid and tsid not in twins:
                    ts = parse_timestamp(rec.get("TimestampAuthentication", ""))
                    if ts:
                        twins[tsid] = (rec.get("Username", ""), rec.get("PrivateIP", ""), ts)
                continue
        sid = rec.get("SessionID")
        if not sid:
            continue

        acc = state.get(sid)
        if acc is None:
            auth_ts = parse_timestamp(rec.get("TimestampAuthentication", ""))
            if not auth_ts:
                continue
            state[sid] = _SessionAcc(rec, auth_ts, tz)
        else:
            acc.ingest(rec, tz)

    sessions = []
    probes: "dict[tuple, list]" = defaultdict(list)
    for sid, acc in state.items():
        row = _emit_row(sid, acc, tz)
        if row is not None:
            sessions.append(row)
        elif acc.unauth_ts is not None and acc.last_priv and _is_public_ip(acc.last_pub):
            probes[(acc.username, acc.last_priv)].append(
                (acc.first_auth_ts, acc.last_pub, acc.last_city, acc.last_country))
    del state

    _annotate_paths(sessions, probes, twins)
    # SessionID as the last key: ties on the start second (parallel tunnels)
    # get a stable order, so Track IDs do not change between regenerations.
    sessions.sort(key=lambda s: (s["Username"], s["Date"], s["Session Start"],
                                 s["_session_ids"][0]))
    sessions = merge_sessions(sessions, decisions)
    _annotate_tracks(sessions, trim_stale_end)
    for s in sessions:
        _finalize_row(s)
        for key in _INTERNAL_KEYS:
            s.pop(key, None)
    return sessions


_INTERNAL_KEYS = ("_start_dt", "_end_dt", "_ip_history", "_last_act", "_n_attempts",
                  "_probe", "_via_pse", "Public IP", "Private IP")


def _annotate_paths(sessions: list, probes: dict, twins: dict) -> None:
    """Mark sessions seen through a Private Service Edge and recover their geo.

    - Via PSE: a session dropped by max_client_version (the Service Edge
      leg, logged with the PSE version) starts within PSE_TWIN_WINDOW_SECONDS
      of the session, same user and Private IP.
    - Probe geo: a session whose PublicIP is not global (the PSE sees the
      LAN address, so City is empty) borrows Public IP, City and Country from
      the sub-5 s probe of the same user and Private IP that preceded it by
      at most PROBE_GEO_WINDOW_SECONDS (the probe goes through a Public
      Service Edge and carries the real egress).
    """
    twin_idx: "dict[tuple, list]" = defaultdict(list)
    for user, priv, ts in twins.values():
        if priv:
            twin_idx[(user, priv)].append(ts)
    for lst in twin_idx.values():
        lst.sort()
    probe_idx = {}
    for key, lst in probes.items():
        lst.sort(key=lambda p: p[0])
        probe_idx[key] = ([p[0] for p in lst], lst)

    twin_win = timedelta(seconds=PSE_TWIN_WINDOW_SECONDS)
    probe_win = timedelta(seconds=PROBE_GEO_WINDOW_SECONDS)
    for s in sessions:
        priv = s.get("Private IP", "")
        if not priv:
            continue
        key = (s["Username"], priv)
        start = s["_start_dt"]
        times = twin_idx.get(key)
        if times:
            i = bisect.bisect_left(times, start - twin_win)
            if i < len(times) and times[i] <= start + twin_win:
                s["_via_pse"] = True
        if not _is_public_ip(s.get("Public IP", "")) and key in probe_idx:
            ptimes, plist = probe_idx[key]
            i = bisect.bisect_right(ptimes, start) - 1
            if i >= 0 and start - ptimes[i] <= probe_win:
                s["_probe"] = plist[i][1:]


_DESCRIPTIVE_FIELDS = ("Device", "Platform", "Client Version", "Trusted Network")


def _start_chain(s: dict) -> dict:
    """Start a new merge chain from a session, isolating mutable state."""
    new = s.copy()
    new["_session_ids"] = list(s.get("_session_ids", []))
    new["_ip_history"] = list(s.get("_ip_history", []))
    return new


def _merge_decision(current: dict, s: dict, gap_sec: float) -> "tuple[bool, str, str]":
    """Decide whether s should be merged into the current chain, and why.

    Two sessions merge when, within the same Trusted Network and gap <= 60s,
    at least one of these holds (a different Trusted Network does not stop
    the merge when Device, Public IP and Private IP all match one segment of
    the chain, see `_same_uplink`):
      1. same Public IP as some segment already in the chain (same uplink),
      2. same Private IP as some segment in the chain (Public/Private Edge
         transition: client interface unchanged, egress path differs),
      3. temporal overlap with the chain's running max end (ZPA tunnel
         switchover: the new tunnel comes up before the old DISCONNECT lands),
         on the same Device.

    Returns (merge, rule, detail): `rule` is a stable machine-readable key
    and `detail` a human explanation, both surfaced by the debug tools.
    """
    if gap_sec > SESSION_MERGE_GAP_SECONDS:
        return False, "gap_too_large", (
            f"gap {gap_sec:.0f}s > {SESSION_MERGE_GAP_SECONDS}s")
    cur_tn = current.get("Trusted Network", "")
    s_tn = s.get("Trusted Network", "")
    if cur_tn != s_tn:
        if _same_uplink(current, s):
            return True, "same_uplink", (
                f"same device, Public IP {s.get('Public IP')} and Private IP "
                f"{s.get('Private IP')}; Trusted Network '{cur_tn or 'none'}' -> "
                f"'{s_tn or 'none'}' (gap {gap_sec:.0f}s)")
        return False, "trusted_network_changed", (
            f"Trusted Network '{cur_tn or 'none'}' -> '{s_tn or 'none'}'")

    s_pub = s.get("Public IP", "")
    s_priv = s.get("Private IP", "")
    history = current.get("_ip_history", [])
    chain_pubs = {seg[2] for seg in history if seg[2]}
    chain_privs = {seg[3] for seg in history if seg[3]}

    if s_pub and s_pub in chain_pubs:
        return True, "same_public_ip", f"same Public IP {s_pub} (gap {gap_sec:.0f}s)"
    if s_priv and s_priv in chain_privs:
        return True, "same_private_ip", f"same Private IP {s_priv} (gap {gap_sec:.0f}s)"
    if gap_sec < 0:
        cur_dev, s_dev = current.get("Device", ""), s.get("Device", "")
        if cur_dev and s_dev and cur_dev != s_dev:
            # Two devices of one user active at once: a concurrent access the
            # report must show, not a tunnel switchover to fold away.
            return False, "device_changed", (
                f"overlaps by {-gap_sec:.0f}s but from another device ({cur_dev} -> {s_dev})")
        return True, "overlap", f"overlaps the track by {-gap_sec:.0f}s"
    return False, "no_common_ip", (
        f"no Public/Private IP in common and no overlap (gap {gap_sec:.0f}s)")


def _same_uplink(current: dict, s: dict) -> bool:
    """Same device on exactly the same uplink as one segment of the chain.

    ZCC can keep two tunnels up at once from one device and one network, and
    only one of them may carry TrustedNetworksNames: the Trusted Network is
    then an attribute of the tunnel, not of the network, and must not split
    the row. Requiring the same Device, Public IP and Private IP on a single
    segment keeps a real change of network (other IPs) or a second device
    apart.
    """
    cur_dev, s_dev = current.get("Device", ""), s.get("Device", "")
    s_pub, s_priv = s.get("Public IP", ""), s.get("Private IP", "")
    if not (cur_dev and cur_dev == s_dev and s_pub and s_priv):
        return False
    return any(seg[2] == s_pub and seg[3] == s_priv
               for seg in current.get("_ip_history", []))


def _can_merge(current: dict, s: dict, gap_sec: float) -> bool:
    """Boolean form of _merge_decision (kept for callers and tests)."""
    return _merge_decision(current, s, gap_sec)[0]


def merge_sessions(sessions: list, decisions: Optional[list] = None) -> list:
    """Merge consecutive sessions for the same user/date.

    ZPA emits multiple overlapping SessionIDs per physical user session
    (uplink rotation, dual-tunnel App Connectors, Public/Private Service
    Edge transitions, post-network-change tunnel teardown). Sessions are
    consolidated so the row reflects the full activity span (max end across
    merged segments), the total bytes, and the union of IP addresses seen.

    The newest chain of the user/day is tried first. When it refuses the
    session, the earlier chains of the same day and Device are tried too,
    newest first (rule `earlier_track`): a device that alternates between two
    networks (office LAN and a phone hotspot, a few minutes of flapping) or a
    user with two devices interleaves the chains, and comparing only with the
    newest one would start a new row at every switch.

    When `decisions` is a list, one dict per input session is appended with
    the outcome (merged / new_track), the rule that fired and the gap: this
    is what the debug tools show to explain the aggregation.
    """
    def note(s: dict, action: str, rule: str, detail: str, gap=None) -> None:
        if decisions is not None:
            decisions.append({
                "sid": (s.get("_session_ids") or [""])[0],
                "username": s.get("Username", ""),
                "date": s.get("Date", ""),
                "action": action, "rule": rule, "detail": detail,
                "gap_s": None if gap is None else round(gap),
            })

    if not sessions:
        return sessions

    merged = []
    chains: list = []  # chains of the current user/day, in start order

    for s in sessions:
        if not chains or s["Username"] != chains[-1]["Username"] \
                or s["Date"] != chains[-1]["Date"]:
            note(s, "new_track", "first", "first session of the day")
            merged.extend(chains)
            chains = [_start_chain(s)]
            continue

        current = chains[-1]
        ok, rule, detail, gap_sec = _chain_decision(current, s)
        if ok:
            note(s, "merged", rule, detail, gap_sec)
            _absorb(current, s)
            continue

        earlier = _earlier_chain_decision(chains[:-1], s)
        if earlier is not None:
            target, e_detail, e_gap = earlier
            note(s, "merged", "earlier_track",
                 f"joins earlier track {target['_session_ids'][0]}: {e_detail}; "
                 f"newest track {current['_session_ids'][0]}: {detail}", e_gap)
            _absorb(target, s)
            continue

        note(s, "new_track", rule, detail, gap_sec)
        chains.append(_start_chain(s))

    merged.extend(chains)
    return merged


def _chain_decision(chain: dict, s: dict) -> "tuple[bool, str, str, Optional[float]]":
    """Merge decision of s against one chain: (merge, rule, detail, gap_s)."""
    if chain["Session End"] == "In corso":
        # The chain has no DISCONNECTED yet, so there is no gap to
        # measure: the two are concurrent. Merge only on the IP rules
        # (two parallel tunnels of one device on one uplink), never on a
        # blind overlap, so that a second device or network stays apart.
        ok, rule, detail = _open_chain_decision(chain, s)
        if not ok:
            return False, "chain_in_progress", (
                "previous track has no DISCONNECTED yet (In corso) and " + detail), None
        return True, rule, detail, 0.0

    cur_end_dt = chain.get("_end_dt")
    next_start_dt = s.get("_start_dt")
    if cur_end_dt is None or next_start_dt is None:
        return False, "chain_in_progress", "missing start/end time", None
    gap_sec = (next_start_dt - cur_end_dt).total_seconds()

    ok, rule, detail = _merge_decision(chain, s, gap_sec)
    if not ok:
        burst = _attempt_burst_decision(chain, s, gap_sec)
        if burst is not None:
            ok, rule, detail = burst
    return ok, rule, detail, gap_sec


def _earlier_chain_decision(chains: list, s: dict) -> "Optional[tuple[dict, str, Optional[float]]]":
    """First earlier chain (newest first) of the same Device that accepts s.

    Only chains still open or ending within the largest gap a rule accepts
    (the attempt burst one for an attempt) are candidates; the usual rules
    then decide. Same Device is required: two devices behind one NAT must
    never be folded through an older chain. Returns (chain, detail, gap_s)
    or None.
    """
    s_dev = s.get("Device", "")
    s_start = s.get("_start_dt")
    if not s_dev or s_start is None:
        return None
    max_gap = ATTEMPT_BURST_GAP_SECONDS if s.get("_n_attempts") else SESSION_MERGE_GAP_SECONDS
    for chain in reversed(chains):
        if chain.get("Device", "") != s_dev:
            continue
        end = chain.get("_end_dt")
        if chain["Session End"] != "In corso" and (
                end is None or (s_start - end).total_seconds() > max_gap):
            continue
        ok, rule, detail, gap_sec = _chain_decision(chain, s)
        if ok:
            return chain, f"{rule}, {detail}", gap_sec
    return None


def _open_chain_decision(current: dict, s: dict) -> "tuple[bool, str, str]":
    """Merge decision when the current chain is still open (In corso)."""
    cur_dev, s_dev = current.get("Device", ""), s.get("Device", "")
    if cur_dev and s_dev and cur_dev != s_dev:
        return False, "chain_in_progress", f"device changed ({cur_dev} -> {s_dev})"
    ok, rule, detail = _merge_decision(current, s, 0.0)
    if ok:
        return True, rule, detail.replace("(gap 0s)", "(track still open)")
    return False, rule, detail.replace(" (gap 0s)", "")


def _attempt_burst_decision(current: dict, s: dict,
                            gap_sec: float) -> "Optional[tuple[bool, str, str]]":
    """Collapse consecutive connection attempts from one uplink into one row.

    Applies only when both the chain and the new session are attempts: a real
    session is never absorbed by this rule and never absorbs attempts beyond
    the normal 60 s rules.
    """
    if not s.get("_n_attempts") or current.get("_n_attempts", 0) != len(current["_session_ids"]):
        return None
    if gap_sec > ATTEMPT_BURST_GAP_SECONDS:
        return None
    if current.get("Trusted Network", "") != s.get("Trusted Network", ""):
        return None
    history = current.get("_ip_history", [])
    s_pub, s_priv = s.get("Public IP", ""), s.get("Private IP", "")
    if (s_pub and s_pub in {seg[2] for seg in history}) or \
            (s_priv and s_priv in {seg[3] for seg in history}):
        return True, "attempt_burst", (
            f"connection attempt from the same uplink (gap {gap_sec:.0f}s "
            f"<= {ATTEMPT_BURST_GAP_SECONDS}s)")
    return None


def _absorb(current: dict, s: dict) -> None:
    """Fold session s into the chain: ids, IP history, bytes, end, flags.

    A row joined across tunnels with and without Trusted Network (rule
    `same_uplink`) keeps the non-empty value, whichever segment it came from.
    """
    trusted = current.get("Trusted Network", "") or s.get("Trusted Network", "")
    _absorb_segment(current, s)
    if not current.get("Trusted Network"):
        current["Trusted Network"] = trusted


def _absorb_segment(current: dict, s: dict) -> None:
    current["_session_ids"].extend(s.get("_session_ids", []))
    current["_ip_history"].extend(s.get("_ip_history", []))
    current["Bytes Rx"] = current["Bytes Rx"] + s["Bytes Rx"]
    current["Bytes Tx"] = current["Bytes Tx"] + s["Bytes Tx"]
    current["_n_attempts"] = current.get("_n_attempts", 0) + s.get("_n_attempts", 0)
    if s.get("_last_act") and (current.get("_last_act") is None or s["_last_act"] > current["_last_act"]):
        current["_last_act"] = s["_last_act"]
    if current.get("_probe") is None and s.get("_probe") is not None:
        current["_probe"] = s["_probe"]
    current["_via_pse"] = bool(current.get("_via_pse") or s.get("_via_pse"))

    if current["Session End"] == "In corso":
        return  # an open chain stays open; descriptive fields stay its own
    cur_end_dt = current.get("_end_dt")
    s_end_dt = s.get("_end_dt")
    if s["Session End"] == "In corso":
        current["Session End"] = "In corso"
        current["Duration"] = "In corso"
        current["_end_dt"] = None
        for field in _DESCRIPTIVE_FIELDS:
            current[field] = s[field]
    elif s_end_dt is not None and s_end_dt > cur_end_dt:
        current["Session End"] = s["Session End"]
        current["_end_dt"] = s_end_dt
        duration_sec = (s_end_dt - current["_start_dt"]).total_seconds()
        current["Duration"] = format_duration(duration_sec)
        for field in _DESCRIPTIVE_FIELDS:
            current[field] = s[field]
    # else: segment ended earlier than running max, only bytes/history accumulated.


def _annotate_tracks(rows: list, trim_stale_end: bool = False) -> None:
    """Per-row reading aids, computed after the merge (nothing is merged here).

    - Track ID / Sessions / Attempts / End Date / Last Activity.
    - End Reason: "in corso", "attempts" (only connection attempts),
      "timeout (idle N min)" when Rx stopped >= TIMEOUT_IDLE_SECONDS before
      the DISCONNECTED (the broker closed a dead tunnel), "disconnect (idle
      N min)" when it stopped at least one heartbeat before, else
      "disconnect".
    - Parallel To: Track IDs of the same user's rows overlapping in time
      (logged intervals; an open row runs to the end of time).
    - Stale Tunnel: a timed-out row that overlaps a row started after its
      last activity, i.e. the old tunnel waiting for the timeout while the
      user already works on the new one. Also a timed-out row that overlaps
      a row of the same Device still receiving bytes after its last
      activity: the new tunnel came up a few minutes before the old one went
      quiet (activity is only seen at the 4-minute heartbeats, and network
      flapping opens tunnels on both sides). Two overlapping rows that both
      keep receiving bytes until their ends are NOT stale: that is a real
      concurrent access.
    With `trim_stale_end`, a stale row ends at its last activity and the
    logged end is kept in `_logged_end`.
    """
    for r in rows:
        ids = r["_session_ids"]
        start, end = r["_start_dt"], r.get("_end_dt")
        last = r.get("_last_act") or start
        if end is not None and last > end:
            last = end
        if last < start:
            last = start
        r["_last_act"] = last
        r["Track ID"] = ids[0] if ids else ""
        r["Sessions"] = len(ids)
        r["Attempts"] = r.get("_n_attempts", 0)
        r["End Date"] = end.strftime("%Y-%m-%d") if end is not None else ""
        r["Last Activity"] = _format_last_activity(last, start)
        r["Parallel To"] = ""
        r["Stale Tunnel"] = ""
        r["_timeout"] = False
        if end is None:
            r["End Reason"] = "in corso"
        elif ids and r["Attempts"] == len(ids):
            r["End Reason"] = "attempts"
        else:
            idle = (end - last).total_seconds()
            if idle >= TIMEOUT_IDLE_SECONDS:
                r["End Reason"] = f"timeout (idle {int(idle // 60)} min)"
                r["_timeout"] = True
            elif idle >= HEARTBEAT_SECONDS:
                r["End Reason"] = f"disconnect (idle {int(idle // 60)} min)"
            else:
                r["End Reason"] = "disconnect"

    i = 0
    while i < len(rows):
        j = i
        while j < len(rows) and rows[j]["Username"] == rows[i]["Username"] \
                and rows[j]["Date"] == rows[i]["Date"]:
            j += 1
        group = sorted(rows[i:j], key=lambda r: r["_start_dt"])
        parallel: "dict[int, list]" = defaultdict(list)
        for a in range(len(group)):
            ra = group[a]
            a_end = ra.get("_end_dt")
            for b in range(a + 1, len(group)):
                rb = group[b]
                if a_end is not None and rb["_start_dt"] >= a_end:
                    break
                parallel[a].append(rb)
                parallel[b].append(ra)
                if ra["_timeout"] and (rb["_start_dt"] >= ra["_last_act"]
                                       or _outlived_on_device(ra, rb)):
                    ra["Stale Tunnel"] = "yes"
                if rb["_timeout"] and _outlived_on_device(rb, ra):
                    rb["Stale Tunnel"] = "yes"
        for a, others in parallel.items():
            group[a]["Parallel To"] = ", ".join(o["Track ID"] for o in others)
        i = j

    for r in rows:
        r.pop("_timeout", None)
        if trim_stale_end and r["Stale Tunnel"]:
            last = r["_last_act"]
            r["_logged_end"] = r["Session End"]
            r["Session End"] = last.strftime("%H:%M:%S")
            r["End Date"] = last.strftime("%Y-%m-%d")
            r["Duration"] = format_duration((last - r["_start_dt"]).total_seconds())
            r["_end_dt"] = last


def _outlived_on_device(row: dict, other: dict) -> bool:
    """`other`, overlapping `row` on the same Device, received bytes after
    `row`'s last activity: `row` is the tunnel left behind."""
    dev = row.get("Device", "")
    return bool(dev) and dev == other.get("Device", "") \
        and other["_last_act"] > row["_last_act"]


def _format_last_activity(last: datetime, start: datetime) -> str:
    """HH:MM:SS, with the date in front when it is not the row's start day:
    a tunnel that is only re-authenticated (no DISCONNECTED) can keep
    receiving data into the next day."""
    if last.date() != start.date():
        return last.strftime("%Y-%m-%d %H:%M:%S")
    return last.strftime("%H:%M:%S")


def _finalize_row(row: dict) -> None:
    """Compute Main/Other Public/Private IPs and resolve City/Country.

    Effective duration per segment is computed by truncating each segment's
    end at the next segment's start (Rule A: ZPA keeps the old tunnel alive
    for a while after a network change, but in practice the user is already
    on the new one).

    Main = IP with the largest cumulative effective duration. Other = the
    remaining IPs, listed by descending duration. RFC1918 addresses that ZPA
    reports in the PublicIP field are excluded from the Public columns
    (those represent Private Service Edge paths with no NAT, not real public
    egresses); they remain represented in the Private columns.
    """
    history = row.get("_ip_history", [])
    sorted_hist = sorted(history, key=lambda h: h[0])
    n = len(sorted_hist)

    public_durations: "dict[str, float]" = defaultdict(float)
    private_durations: "dict[str, float]" = defaultdict(float)
    public_to_geo: "dict[str, tuple]" = {}
    seg_durations: list = []

    for i, (start, end, pub, priv, city, country) in enumerate(sorted_hist):
        if i + 1 < n:
            next_start = sorted_hist[i + 1][0]
            eff_end = next_start if end is None else min(end, next_start)
        else:
            eff_end = end
        duration = 0.0 if eff_end is None else max((eff_end - start).total_seconds(), 0.0)
        seg_durations.append(duration)
        if pub:
            public_durations[pub] += duration
            if pub not in public_to_geo:
                public_to_geo[pub] = (city, country)
        if priv:
            private_durations[priv] += duration

    public_class = {ip: dur for ip, dur in public_durations.items() if _is_public_ip(ip)}
    if public_class:
        ranked_pub = sorted(public_class.items(), key=lambda x: -x[1])
        main_pub = ranked_pub[0][0]
        other_pub = [ip for ip, _ in ranked_pub[1:]]
        main_city, main_country = public_to_geo.get(main_pub, ("", ""))
    else:
        main_pub = ""
        other_pub = []
        if seg_durations and any(d > 0 for d in seg_durations):
            longest_idx = max(range(n), key=lambda i: seg_durations[i])
            main_city = sorted_hist[longest_idx][4]
            main_country = sorted_hist[longest_idx][5]
        elif sorted_hist:
            main_city = sorted_hist[0][4]
            main_country = sorted_hist[0][5]
        else:
            main_city, main_country = "", ""

    if private_durations:
        ranked_priv = sorted(private_durations.items(), key=lambda x: -x[1])
        main_priv = ranked_priv[0][0]
        other_priv = [ip for ip, _ in ranked_priv[1:]]
    else:
        main_priv = ""
        other_priv = []

    row["Main Public IP"] = main_pub
    row["Other Public IPs"] = ", ".join(other_pub)
    row["Main Private IP"] = main_priv
    row["Other Private IPs"] = ", ".join(other_priv)
    probe_pub = ""
    if not main_pub and row.get("_probe"):
        # Private Service Edge path: the egress comes from the probe.
        probe_pub, probe_city, probe_country = row["_probe"]
        if not main_city:
            main_city, main_country = probe_city, probe_country

    row["City"] = main_city
    row["Country"] = main_country
    row["Via PSE"] = "yes" if row.get("_via_pse") else ""
    row["Probe Public IP"] = probe_pub


def format_duration(seconds: float) -> str:
    """Format seconds into HH:MM:SS."""
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = int(seconds % 60)
    return f"{h:02d}:{m:02d}:{s:02d}"
