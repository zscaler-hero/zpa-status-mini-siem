"""Aggregation rules added after the field review of real customer days.

Synthetic, anonymised records (example.com users, documentation IP ranges)
reproducing each pattern: parallel open tunnels (duplicate rows), connection
attempt bursts, stale tunnels after a network change, Private Service Edge
sessions with their probe and Service Edge twin, concurrent devices, two
tunnels of one device of which only one carries the Trusted Network.
"""

import os
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from report_generator import find_log_sources
from session_parser import build_sessions

TZ = ZoneInfo("Europe/Rome")
UTC = timezone.utc
DAY = datetime(2026, 3, 10, tzinfo=UTC)  # 2026-03-10, CET (UTC+1)
HOME = ("203.0.113.10", "192.168.1.20")
# Must be a globally routable address (documentation ranges are not); this
# is example.com's, not anyone's real egress.
OFFICE_EGRESS = "93.184.216.34"
LAN = "10.20.30.40"


def at(h, m, s=0):
    return DAY.replace(hour=h, minute=m, second=s)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def rec(sid, status, auth, t, rx, unauth=None, user="u1@example.com", pub=HOME[0],
        priv=HOME[1], tn=(), host="LT-0001", ver="4.7.0.317", city="Bologna"):
    return {
        "Username": user, "SessionID": sid,
        "SessionStatus": "ZPN_STATUS_" + status,
        "TimestampAuthentication": iso(auth),
        "TimestampUnAuthentication": iso(unauth) if unauth else "",
        "ClientType": "zpn_client_type_zapp", "Version": ver,
        "PublicIP": pub, "PrivateIP": priv, "City": city, "CountryCode": "IT",
        "Hostname": host, "Platform": "windows", "TrustedNetworksNames": list(tn),
        "TotalBytesRx": rx, "TotalBytesTx": 1000,
        # syslog receive time, as kept by iter_log_records (server local time)
        "_recv": syslog_prefix(t),
    }


def syslog_prefix(t):
    lt = t.astimezone(TZ)
    return f"{lt:%b} {lt.day:>2} {lt:%H:%M:%S} 10.0.0.1  "


def session(sid, start, end, rx_until=None, step=240, **kw):
    """AUTHENTICATED heartbeats every `step` s from start; Rx grows until
    `rx_until` (default: the end), then stays flat; DISCONNECTED at `end`
    (None = still open)."""
    out, rx = [], 24000
    rx_until = rx_until or end
    t = start
    stop = end or start + timedelta(seconds=step * 3)
    while t < stop:
        if rx_until is None or t <= rx_until:
            rx += 50000
        out.append(rec(sid, "AUTHENTICATED", start, t, rx, **kw))
        t += timedelta(seconds=step)
    if end is not None:
        if rx_until >= end:  # active until the end: the close carries traffic
            rx += 1000
        out.append(rec(sid, "DISCONNECTED", start, end, rx, unauth=end, **kw))
    return out


def build(records, **kw):
    decisions = []
    rows = build_sessions(records, TZ, max_client_version=20, decisions=decisions, **kw)
    return rows, decisions


def test_parallel_open_tunnels_are_one_row():
    """Two SessionIDs from the same uplink, same second, both still open:
    one row (the customer saw two rows identical but for the bytes)."""
    recs = session("A", at(12, 22, 33), None) + session("B", at(12, 22, 33), None)
    rows, decisions = build(recs)
    assert len(rows) == 1
    assert rows[0]["Sessions"] == 2 and rows[0]["Session End"] == "In corso"
    assert rows[0]["Track ID"] == "A"
    assert [d["rule"] for d in decisions] == ["first", "same_public_ip"]


def test_open_chain_keeps_other_networks_and_devices_apart():
    other_net = session("B", at(12, 30), None, pub="203.0.113.99", priv="192.168.7.7")
    other_dev = session("C", at(12, 40), None, host="LT-0002")
    rows, decisions = build(session("A", at(12, 22), None) + other_net + other_dev)
    assert len(rows) == 3
    assert {d["rule"] for d in decisions[1:]} == {"chain_in_progress"}
    assert "device changed" in decisions[2]["detail"]


def test_attempt_burst_collapses_into_one_row():
    recs = []
    for i in range(6):  # one attempt every 2 min, 2 records, 8 s, ~24 KB Rx
        start = at(3, 45) + timedelta(seconds=120 * i)
        end = start + timedelta(seconds=8)
        recs += [rec(f"F{i}", "AUTHENTICATED", start, start, 24000),
                 rec(f"F{i}", "DISCONNECTED", start, end, 24000, unauth=end)]
    recs += session("REAL", at(9, 0), at(11, 0))
    rows, decisions = build(recs)
    assert len(rows) == 2
    burst, real = rows
    assert burst["Attempts"] == 6 and burst["Sessions"] == 6
    assert burst["End Reason"] == "attempts"
    assert real["Attempts"] == 0 and real["End Reason"] == "disconnect"
    assert [d["rule"] for d in decisions].count("attempt_burst") == 5


def test_stale_tunnel_after_network_change():
    """Home tunnel stops receiving at 13:46, the device joins the office LAN
    at 13:47, the broker closes the home tunnel by timeout at 14:00."""
    home = session("HOME", at(12, 46), at(14, 0, 29), rx_until=at(13, 46))
    office = session("LAN1", at(13, 47, 35), at(17, 0), pub=LAN, priv=LAN, tn=("Corp",))
    rows, _ = build(home + office)
    assert len(rows) == 2  # different Trusted Network: never merged
    h, o = rows
    assert h["End Reason"].startswith("timeout (idle ")
    assert h["Stale Tunnel"] == "yes" and h["Parallel To"] == "LAN1"
    assert o["Stale Tunnel"] == "" and o["Parallel To"] == "HOME"
    assert h["Session End"] == "15:00:29"  # logged end kept by default

    rows, _ = build(home + office, trim_stale_end=True)
    h = rows[0]
    assert h["Session End"] == h["Last Activity"] != "15:00:29"
    assert h["_logged_end"] == "15:00:29"


def test_concurrent_access_is_not_stale():
    """Both overlapping rows keep receiving bytes: a real concurrent access."""
    a = session("A", at(9, 0), at(12, 0))
    b = session("B", at(10, 0), at(11, 0), pub="203.0.113.99", priv="192.168.7.7",
                host="LT-0002")
    rows, decisions = build(a + b)
    assert len(rows) == 2
    assert all(r["Stale Tunnel"] == "" for r in rows)
    assert rows[0]["Parallel To"] == "B"


def test_overlap_from_another_device_is_not_merged():
    a = session("A", at(9, 0), at(10, 0), rx_until=at(9, 50))
    b = session("B", at(9, 58), at(11, 0), pub="203.0.113.99", priv="192.168.7.7",
                host="LT-0002")
    rows, decisions = build(a + b)
    assert len(rows) == 2
    assert decisions[1]["rule"] == "device_changed"


def test_parallel_tunnel_without_trusted_network_joins_the_row():
    """One device opens two tunnels on the same uplink; only the first one
    carries TrustedNetworksNames. One row, with the Trusted Network kept."""
    up = dict(pub=OFFICE_EGRESS, priv=LAN)
    main = session("TN", at(9, 0), at(15, 0), tn=("Corp",), **up)
    twin = session("NOTN", at(9, 0, 20), at(15, 0, 5), **up)
    rows, decisions = build(main + twin)
    assert len(rows) == 1
    assert rows[0]["Sessions"] == 2 and rows[0]["Trusted Network"] == "Corp"
    assert decisions[1]["rule"] == "same_uplink"

    # Same pair, the tunnel without Trusted Network first: the value is kept
    # even when the descriptive fields come from it.
    rows, _ = build(session("NOTN", at(9, 0), at(15, 0, 5), **up)
                    + session("TN", at(9, 0, 20), at(15, 0), tn=("Corp",), **up))
    assert len(rows) == 1 and rows[0]["Trusted Network"] == "Corp"

    # Both still open (no DISCONNECTED yet): same answer.
    rows, decisions = build(session("TN", at(9, 0), None, tn=("Corp",), **up)
                            + session("NOTN", at(9, 0, 20), None, **up))
    assert len(rows) == 1 and decisions[1]["rule"] == "same_uplink"


def test_trusted_network_change_on_other_ips_stays_apart():
    """Leaving the office for a home network: other IPs, two rows."""
    office = session("LAN1", at(9, 0), at(12, 0), tn=("Corp",), pub=LAN, priv=LAN)
    home = session("HOME", at(11, 59, 50), at(14, 0))
    rows, decisions = build(office + home)
    assert len(rows) == 2 and decisions[1]["rule"] == "trusted_network_changed"


def test_same_uplink_needs_the_same_device():
    up = dict(pub=OFFICE_EGRESS, priv=LAN)
    a = session("A", at(9, 0), at(12, 0), tn=("Corp",), **up)
    b = session("B", at(9, 0, 20), at(12, 0), host="LT-0002", **up)
    rows, decisions = build(a + b)
    assert len(rows) == 2 and decisions[1]["rule"] == "trusted_network_changed"


def test_flapping_between_two_networks_rejoins_the_earlier_track():
    """Office LAN all day; at 14:53 the device also joins a phone hotspot
    and flaps between the two for a few minutes, then works on the hotspot.
    Each network keeps one row, and the office one is the tunnel left
    behind: the hotspot row started before its last activity, so only the
    "still active on the same device" condition marks it stale."""
    office = dict(pub=LAN, priv=LAN, tn=("Corp",))
    recs = (session("O1", at(7, 9), at(15, 7), rx_until=at(14, 53), **office)
            + session("H1", at(14, 53, 15), at(14, 54, 4))
            + session("O2", at(14, 53, 39), at(15, 10, 32), rx_until=at(14, 57, 39), **office)
            + session("H2", at(14, 54, 4), at(15, 20, 34)))
    rows, decisions = build(recs, trim_stale_end=True)
    assert len(rows) == 2
    o, h = rows
    assert o["Track ID"] == "O1" and o["Sessions"] == 2
    assert h["Track ID"] == "H1" and h["Sessions"] == 2
    rules = {d["sid"]: d["rule"] for d in decisions}
    assert rules["O2"] == "earlier_track" and rules["H2"] == "same_public_ip"
    assert "joins earlier track O1" in next(d["detail"] for d in decisions if d["sid"] == "O2")
    assert o["End Reason"].startswith("timeout (idle ")
    assert o["Stale Tunnel"] == "yes" and o["Session End"] == o["Last Activity"] == "15:57:39"
    assert h["Stale Tunnel"] == "" and h["End Reason"] == "disconnect"


def test_two_interleaved_devices_keep_one_row_each():
    """A second laptop's row between two sessions of the first one must not
    split the first laptop's row."""
    a1 = session("A1", at(8, 0), at(11, 0))
    b = session("B", at(10, 0), at(13, 0), pub="198.51.100.20", priv="192.168.9.9",
                host="LT-0002")
    a2 = session("A2", at(10, 59, 30), at(14, 0))
    rows, decisions = build(a1 + b + a2)
    assert [r["Track ID"] for r in rows] == ["A1", "B"]
    assert rows[0]["Sessions"] == 2 and rows[0]["Session End"] == "15:00:00"
    assert decisions[2]["rule"] == "earlier_track"


def test_earlier_track_needs_the_same_device():
    """Two devices behind one NAT: the third session shares the first one's
    Public IP but comes from another device, so it stays apart."""
    a = session("A", at(8, 0), at(11, 0))
    b = session("B", at(9, 0), at(12, 0), pub="198.51.100.20", priv="192.168.9.9",
                host="LT-0002")
    c = session("C", at(10, 0), at(12, 0), priv="192.168.1.77", host="LT-0003")
    rows, decisions = build(a + b + c)
    assert len(rows) == 3
    assert decisions[2]["rule"] == "device_changed"


def test_activity_on_another_device_does_not_make_a_row_stale():
    """The timed-out row on LT-0001 overlaps LT-0002, which keeps receiving
    after it went quiet but started before: two devices, not a tunnel left
    behind."""
    a = session("A", at(9, 0), at(10, 0), rx_until=at(9, 40))
    b = session("B", at(9, 30), at(11, 0), pub="198.51.100.20", priv="192.168.9.9",
                host="LT-0002")
    rows, _ = build(a + b)
    assert rows[0]["End Reason"].startswith("timeout (idle ")
    assert all(r["Stale Tunnel"] == "" for r in rows)


def test_pse_session_gets_probe_egress_and_twin_flag():
    start = at(8, 0, 54)
    probe_end = at(8, 0, 49) + timedelta(milliseconds=500)
    probe = [rec("P", "AUTHENTICATED", at(8, 0, 49), at(8, 0, 49), 22000,
                 pub=OFFICE_EGRESS, priv=LAN, tn=("Corp",), city="Milano"),
             rec("P", "DISCONNECTED", at(8, 0, 49), probe_end, 22000, unauth=probe_end,
                 pub=OFFICE_EGRESS, priv=LAN, tn=("Corp",), city="Milano")]
    pse = session("S", start, at(9, 0), pub=LAN, priv=LAN, tn=("Corp",), city="")
    twin = session("T", start + timedelta(seconds=1), at(9, 0), ver="26.58.5",
                   pub="198.51.100.31", priv=LAN, tn=("Corp",), city="Milano")
    rows, _ = build(probe + pse + twin)
    assert len(rows) == 1  # probe and twin are not reported
    r = rows[0]
    assert r["Main Public IP"] == ""  # LAN address is never shown as public
    assert r["Probe Public IP"] == OFFICE_EGRESS
    assert r["City"] == "Milano" and r["Via PSE"] == "yes"


def test_end_date_past_midnight():
    rows, _ = build(session("N", at(22, 30), at(23, 40)))  # 23:30 -> 00:40 local
    assert rows[0]["Date"] == "2026-03-10"
    assert rows[0]["End Date"] == "2026-03-11"
    assert rows[0]["Session End"] == "00:40:00"


def test_find_log_sources_reads_the_day_after_next(tmp_path):
    for name in ("zpa.log-20260310", "zpa.log-20260311.gz", "zpa.log-20260312.gz",
                 "zpa.log-20260313.gz"):
        (tmp_path / name).write_text("")
    paths, _ = find_log_sources(str(tmp_path), "2026-03-10")
    names = sorted(os.path.basename(p) for p in paths)
    assert names == ["zpa.log-20260310", "zpa.log-20260311.gz", "zpa.log-20260312.gz"]


def test_last_activity_on_another_day_carries_the_date():
    """A tunnel ZPA only re-authenticates never sends DISCONNECTED: the row
    stays "In corso" and its last traffic can fall on the next day."""
    start = at(20, 0)  # 21:00 local
    recs, rx, t = [], 24000, start
    while t <= start + timedelta(hours=18):  # until 15:00 local the next day
        rx += 50000
        recs.append(rec("OPEN", "AUTHENTICATED", start, t, rx))
        t += timedelta(seconds=240)
    (row,), _ = build(recs)
    assert row["Session End"] == "In corso"
    assert row["Last Activity"] == "2026-03-11 15:00:00"

    (row,), _ = build(session("SAME", at(9, 0), at(10, 0)))
    assert row["Last Activity"] == "11:00:00"  # same day: time only


def test_json_row_round_trip():
    """json_row_to_session undoes _session_to_json_row on every report
    column, with lists, flags, counters and site fields populated."""
    from report_generator import _session_to_json_row, json_row_to_session
    from session_parser import REPORT_COLUMNS
    from site_enrichment import SITE_COLUMNS

    home = session("HOME", at(12, 46), at(14, 0, 29), rx_until=at(13, 46))
    office = session("LAN1", at(13, 47, 35), at(17, 0), pub=LAN, priv=LAN, tn=("Corp",))
    other = session("OTHER", at(12, 50), at(13, 0), pub="203.0.113.99",
                    priv="192.168.7.7", host="LT-0002")
    rows, _ = build(home + office + other, trim_stale_end=True)
    rows[0].update({"Other Public IPs": "198.51.100.1, 198.51.100.2",
                    "Other Private IPs": "192.168.1.21", "Via PSE": "yes",
                    "Probe Public IP": OFFICE_EGRESS,
                    "Site": "A / B", "Site Type": "Branch", "Site City": "X",
                    "Site Region": "Y", "Site Match": "ambiguous", "Other Sites": "C, D",
                    "_site_candidates": ["A", "B"], "_other_sites": ["C", "D"]})
    assert rows[0]["Stale Tunnel"] == "yes" and rows[0]["Parallel To"]
    for r in rows:
        back = json_row_to_session(_session_to_json_row(r))
        cols = REPORT_COLUMNS + (SITE_COLUMNS if "Site Match" in r else [])
        assert {c: back[c] for c in cols} == {c: r[c] for c in cols}
        if "Site Match" not in r:
            assert all(back[c] == "" for c in SITE_COLUMNS)
    # Keys missing in an older JSON row come back empty, never KeyError.
    assert json_row_to_session({"username": "u"})["Parallel To"] == ""
