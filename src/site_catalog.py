"""Network catalog parsing, validation, quality report and site lookup.

The customer network catalog is a CSV export (one row per site) whose
columns are located by header name, never by position. Every IPv4 network
found in the configured network columns is extracted (labels such as LAN,
WiFi, NAC around it are kept for the quality report only); fixable tokens
are corrected, broken ones are discarded and reported. Optionally the
subnet derived from default gateway + mask is added too.

The module is pure: it parses bytes and answers lookups. Reading
`current.csv` from the state directory is the only I/O (`load_current`).
Fetch, acceptance and history live in `site_fetch.py`.

Lookup is a longest-prefix match over all networks of all active sites,
with equal priority for listed and gateway-derived networks. When the most
specific matching network belongs to more than one site the outcome is
"ambiguous" and every candidate is returned.
"""

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import threading
from typing import Dict, List, Optional, Tuple

# --- Outcomes and quality categories -------------------------------------

MATCHED = "matched"
AMBIGUOUS = "ambiguous"
NO_MATCH = "no_match"
NO_PRIVATE_IP = "no_private_ip"
NOT_TRUSTED = "not_trusted"
CATALOG_UNAVAILABLE = "catalog_unavailable"

OUTCOMES = (MATCHED, AMBIGUOUS, NO_MATCH, NO_PRIVATE_IP, NOT_TRUSTED, CATALOG_UNAVAILABLE)

# Display order of the quality report.
QUALITY_CATEGORIES = (
    "corrected_spacing",
    "corrected_host_bits",
    "swapped_gateway_mask",
    "discarded_truncated",
    "discarded_invalid_octet",
    "discarded_invalid_prefix",
    "discarded_no_prefix",
    "discarded_prefix_too_short",
    "discarded_gateway_mask",
    "row_inactive",
    "row_no_name",
    "row_no_network",
    "merged_duplicate",
    "ambiguous_network",
    "gateway_more_specific_than_other_site",
    "missing_optional_column",
)

# Dotted-number sequences of 2 to 4 groups, optionally followed by a prefix
# with spaces around the slash. A lone number is label text ("LAN 2"), not
# a network fragment.
_TOKEN_RE = re.compile(
    r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){1,3})(?![\d.])(?:(\s*)/(\s*)(\d{1,3}))?(?!\d)"
)
_LABEL_STRIP = " \t\r\n,;:-|"


class CatalogRejected(Exception):
    """The file cannot become (or be used as) the catalog."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


# --- Data classes ----------------------------------------------------------


class SiteNetwork:
    __slots__ = ("network", "source", "column", "label", "raw")

    def __init__(self, network, source, column, label="", raw=""):
        self.network = network        # ipaddress.IPv4Network
        self.source = source          # "listed" | "gateway"
        self.column = column
        self.label = label
        self.raw = raw

    def to_dict(self) -> dict:
        return {"cidr": str(self.network), "source": self.source,
                "column": self.column, "label": self.label, "raw": self.raw}


class Site:
    __slots__ = ("key", "name", "type", "city", "region", "address",
                 "networks", "rows")

    def __init__(self, key, name, type_, city, region, address):
        self.key = key
        self.name = name
        self.type = type_
        self.city = city
        self.region = region
        self.address = address
        self.networks: List[SiteNetwork] = []
        self.rows: List[int] = []


class QualityEntry:
    __slots__ = ("category", "site", "column", "raw", "detail", "row")

    def __init__(self, category, site="", column="", raw="", detail="", row=0):
        self.category = category
        self.site = site
        self.column = column
        self.raw = (raw or "").translate(_CONTROL)[:200]
        self.detail = detail
        self.row = row

    def to_dict(self) -> dict:
        return {"category": self.category, "site": self.site, "column": self.column,
                "raw": self.raw, "detail": self.detail, "row": self.row}


class LookupResult:
    __slots__ = ("outcome", "site", "site_type", "city", "region", "candidates")

    def __init__(self, outcome, site="", site_type="", city="", region="",
                 candidates=None):
        self.outcome = outcome
        self.site = site
        self.site_type = site_type
        self.city = city
        self.region = region
        self.candidates = candidates or []


class SiteCatalog:
    """Parsed catalog: sites, LPM index, quality report and counts."""

    def __init__(self, sites, quality, counts, source_sha256, mapping_fingerprint):
        self.sites: List[Site] = sites
        self.quality: List[QualityEntry] = quality
        self.counts: Dict[str, int] = counts
        self.source_sha256 = source_sha256
        self.mapping_fingerprint = mapping_fingerprint
        # prefixlen -> {network_int: [(site_idx, source), ...]}
        self.index: Dict[int, Dict[int, List[Tuple[int, str]]]] = {}
        self.prefix_lengths: List[int] = []

    def quality_counts(self) -> Dict[str, int]:
        out = {c: 0 for c in QUALITY_CATEGORIES}
        for q in self.quality:
            out[q.category] = out.get(q.category, 0) + 1
        return out


# Human labels of the quality categories (CLI and dashboard).
QUALITY_LABELS = {
    "corrected_spacing": "Corrected: spaces inside a network",
    "corrected_host_bits": "Corrected: host bits set (network address used)",
    "swapped_gateway_mask": "Corrected: gateway and mask swapped",
    "discarded_truncated": "Discarded: truncated network",
    "discarded_invalid_octet": "Discarded: octet above 255",
    "discarded_invalid_prefix": "Discarded: prefix above 32",
    "discarded_no_prefix": "Discarded: address without prefix",
    "discarded_prefix_too_short": "Discarded: prefix shorter than min_prefix_length",
    "discarded_gateway_mask": "Discarded: unusable gateway/mask",
    "row_inactive": "Rows: not active",
    "row_no_name": "Rows: no site name",
    "row_no_network": "Rows: active without any usable network",
    "merged_duplicate": "Merged: same site on several rows",
    "ambiguous_network": "Ambiguous: same network on several sites",
    "gateway_more_specific_than_other_site": "Overlap: gateway subnet inside another site",
    "missing_optional_column": "Missing optional column",
}


# --- Settings ----------------------------------------------------------------


def _norm_header(value: str) -> str:
    return " ".join(value.replace("﻿", "").replace("\xa0", " ").split()).casefold()


# C0/C1 control characters (ANSI escapes included): catalog values reach
# root's terminal through the CLI.
_CONTROL = dict.fromkeys(list(range(0x00, 0x20)) + list(range(0x7F, 0xA0)), " ")


def _norm_text(value: str) -> str:
    return " ".join((value or "").replace("\xa0", " ").translate(_CONTROL).split())


def _settings(cfg) -> dict:
    """Snapshot of the parsing settings (also the input of the fingerprint)."""
    return {
        "encoding": cfg.sites_encoding,
        "delimiter": cfg.sites_delimiter,
        "col_networks": cfg.sites_col_networks,
        "col_site_name": cfg.sites_col_site_name,
        "col_site_type": cfg.sites_col_site_type,
        "col_status": cfg.sites_col_status,
        "col_city": cfg.sites_col_city,
        "col_region": cfg.sites_col_region,
        "col_address": cfg.sites_col_address,
        "col_gateway": cfg.sites_col_gateway,
        "col_mask": cfg.sites_col_mask,
        "use_gateway_subnet": cfg.sites_use_gateway_subnet,
        "active_status_values": [v.casefold() for v in cfg.sites_active_status_values],
        "min_prefix_length": cfg.sites_min_prefix_length,
        "site_type_map": cfg.sites_type_map,
    }


def mapping_fingerprint(cfg) -> str:
    raw = json.dumps(_settings(cfg), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def check_size(nbytes: int, cfg) -> None:
    limit = cfg.sites_max_file_bytes
    if nbytes > limit:
        raise CatalogRejected("too_large", f"{nbytes} bytes > {limit} bytes")


# --- Token classification --------------------------------------------------


def _is_netmask(addr: ipaddress.IPv4Address) -> bool:
    value = int(addr)
    inverted = (~value) & 0xFFFFFFFF
    return value != 0 and (inverted & (inverted + 1)) == 0


def _parse_v4(text: str) -> Optional[ipaddress.IPv4Address]:
    text = text.strip()
    if not text:
        return None
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


def extract_networks(cell: str, min_prefix: int):
    """Extract networks from one cell.

    Returns (accepted, issues): accepted is a list of (network, raw, label,
    corrections) and issues a list of (category, raw, detail).
    """
    accepted = []
    issues = []
    matches = list(_TOKEN_RE.finditer(cell))
    for i, m in enumerate(matches):
        raw = m.group(0)
        end = matches[i + 1].start() if i + 1 < len(matches) else len(cell)
        label = _norm_text(cell[m.end():end].strip(_LABEL_STRIP))
        octets = m.group(1).split(".")
        prefix = m.group(4)
        if len(octets) < 4:
            issues.append(("discarded_truncated", raw.strip(), "incomplete address"))
            continue
        if any(int(o) > 255 for o in octets):
            issues.append(("discarded_invalid_octet", raw.strip(), "octet above 255"))
            continue
        if prefix is None:
            issues.append(("discarded_no_prefix", raw.strip(), "address without prefix"))
            continue
        plen = int(prefix)
        if plen > 32:
            issues.append(("discarded_invalid_prefix", raw.strip(), f"/{plen}"))
            continue
        if plen < min_prefix:
            issues.append(("discarded_prefix_too_short", raw.strip(),
                           f"/{plen} shorter than /{min_prefix}"))
            continue
        corrections = []
        if m.group(2) or m.group(3):
            corrections.append("corrected_spacing")
        net = ipaddress.IPv4Network(f"{m.group(1)}/{plen}", strict=False)
        if str(net.network_address) != m.group(1):
            corrections.append("corrected_host_bits")
        accepted.append((net, raw.strip(), label, corrections))
    return accepted, issues


def _gateway_network(gw_raw: str, mask_raw: str, min_prefix: int):
    """Subnet from gateway + mask. Returns (network or None, issue or None, swapped)."""
    gw_raw, mask_raw = gw_raw.strip(), mask_raw.strip()
    if not gw_raw and not mask_raw:
        return None, None, False
    raw = f"{gw_raw} / {mask_raw}"
    gw, mask = _parse_v4(gw_raw), _parse_v4(mask_raw)
    if gw is None or mask is None:
        return None, ("discarded_gateway_mask", raw, "gateway or mask missing or invalid"), False
    swapped = False
    if not _is_netmask(mask) and _is_netmask(gw):
        gw, mask = mask, gw
        swapped = True
    if not _is_netmask(mask):
        return None, ("discarded_gateway_mask", raw, "mask is not a contiguous netmask"), False
    net = ipaddress.IPv4Network(f"{gw}/{mask}", strict=False)
    if net.prefixlen < min_prefix:
        return None, ("discarded_gateway_mask", raw,
                      f"/{net.prefixlen} shorter than /{min_prefix}"), False
    return net, None, swapped


def _display_type(value: str, type_map: list) -> str:
    value = _norm_text(value)
    if not value:
        return ""
    key = value.casefold()
    for src, display in type_map:
        if key == src:
            return display
    return " ".join(w[:1].upper() + w[1:].lower() for w in value.split())


# --- Parsing ---------------------------------------------------------------


def _resolve_columns(header: list, st: dict, quality: list) -> dict:
    positions = {}
    for idx, name in enumerate(header):
        positions.setdefault(_norm_header(name), idx)

    def find(name):
        return positions.get(_norm_header(name)) if name else None

    cols = {"networks": []}
    for name in st["col_networks"]:
        idx = find(name)
        if idx is None:
            quality.append(QualityEntry("missing_optional_column", column=name,
                                        detail="network column not in header"))
        else:
            cols["networks"].append((name, idx))
    if not cols["networks"]:
        raise CatalogRejected("missing_column", ", ".join(st["col_networks"]) or "col_networks")
    for key in ("col_site_name", "col_status"):
        idx = find(st[key])
        if idx is None:
            raise CatalogRejected("missing_column", st[key] or key)
        cols[key] = idx
    cols["types"] = []
    for name in st["col_site_type"]:
        idx = find(name)
        if idx is None:
            quality.append(QualityEntry("missing_optional_column", column=name))
        else:
            cols["types"].append(idx)
    for key in ("col_city", "col_region", "col_address", "col_gateway", "col_mask"):
        name = st[key]
        idx = find(name)
        if name and idx is None:
            quality.append(QualityEntry("missing_optional_column", column=name))
        cols[key] = idx
    return cols


def parse_catalog(data: bytes, cfg) -> SiteCatalog:
    """Parse catalog bytes with the current mapping. Raises CatalogRejected."""
    errors = cfg.sites_config_errors()
    if errors:
        raise CatalogRejected("bad_config", "; ".join(errors))
    st = _settings(cfg)
    sha = hashlib.sha256(data).hexdigest()
    # A UTF-8 byte-order mark is dropped whatever the configured encoding
    # (decoded as cp1252 it would become part of the first header name).
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode(st["encoding"], errors="strict")
    except LookupError:
        raise CatalogRejected("encoding", f"unknown encoding {st['encoding']}")
    except UnicodeDecodeError as exc:
        raise CatalogRejected("encoding", f"invalid byte at offset {exc.start}")
    if text.startswith("﻿"):
        text = text[1:]
    if not text.strip():
        raise CatalogRejected("empty", "file is empty")
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=st["delimiter"]))
    except (csv.Error, TypeError) as exc:
        raise CatalogRejected("malformed", str(exc))
    if not rows:
        raise CatalogRejected("empty", "file is empty")

    quality: List[QualityEntry] = []
    cols = _resolve_columns(rows[0], st, quality)
    active_values = set(st["active_status_values"])
    min_prefix = st["min_prefix_length"]
    use_gw = st["use_gateway_subnet"] and cols["col_gateway"] is not None \
        and cols["col_mask"] is not None

    def cell(row, idx):
        if idx is None or idx >= len(row):
            return ""
        return row[idx]

    sites: List[Site] = []
    by_key: Dict[str, Site] = {}
    rows_total = rows_inactive = rows_skipped = 0

    for line_no, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        rows_total += 1
        name = _norm_text(cell(row, cols["col_site_name"]))
        status = _norm_text(cell(row, cols["col_status"]))
        if status.casefold() not in active_values:
            rows_inactive += 1
            quality.append(QualityEntry("row_inactive", site=name, raw=status, row=line_no))
            continue
        if not name:
            rows_skipped += 1
            quality.append(QualityEntry("row_no_name", row=line_no))
            continue

        networks: List[SiteNetwork] = []
        seen = set()
        pending_truncated = []
        # The same value often sits in both network columns: report it once.
        reported = set()

        def report(category, column, raw, detail):
            if (category, raw) in reported:
                return
            reported.add((category, raw))
            quality.append(QualityEntry(category, site=name, column=column,
                                        raw=raw, detail=detail, row=line_no))

        for col_name, idx in cols["networks"]:
            accepted, issues = extract_networks(cell(row, idx), min_prefix)
            for net, raw, label, corrections in accepted:
                for corr in corrections:
                    report(corr, col_name, raw, f"-> {net}")
                if net not in seen:
                    seen.add(net)
                    networks.append(SiteNetwork(net, "listed", col_name, label, raw))
            for category, raw, detail in issues:
                if category == "discarded_truncated":
                    pending_truncated.append((col_name, raw, detail))
                else:
                    report(category, col_name, raw, detail)
        # A value cut by the 40-character column is often complete in the
        # other network column: say so, it is not a lost network.
        for col_name, raw, detail in pending_truncated:
            covered = next((n for n in networks
                            if str(n.network.network_address).startswith(raw + ".")
                            or n.raw.startswith(raw)), None)
            if covered is not None:
                detail = f"cut value, likely complete in {covered.column}: {covered.network}"
            report("discarded_truncated", col_name, raw, detail)

        if use_gw:
            gw_raw = cell(row, cols["col_gateway"])
            mask_raw = cell(row, cols["col_mask"])
            net, issue, swapped = _gateway_network(gw_raw, mask_raw, min_prefix)
            if issue:
                category, raw, detail = issue
                quality.append(QualityEntry(category, site=name, column="gateway/mask",
                                            raw=raw, detail=detail, row=line_no))
            if net is not None:
                if swapped:
                    quality.append(QualityEntry("swapped_gateway_mask", site=name,
                                                column="gateway/mask",
                                                raw=f"{gw_raw.strip()} / {mask_raw.strip()}",
                                                detail=f"-> {net}", row=line_no))
                if net not in seen:
                    seen.add(net)
                    networks.append(SiteNetwork(net, "gateway", "gateway/mask", "",
                                                f"{gw_raw.strip()} / {mask_raw.strip()}"))

        if not networks:
            rows_skipped += 1
            quality.append(QualityEntry("row_no_network", site=name, row=line_no))
            continue

        site_type = ""
        for idx in cols["types"]:
            site_type = _display_type(cell(row, idx), st["site_type_map"])
            # A shifted cell can hold a network instead of a type: skip it.
            if site_type and not _TOKEN_RE.search(site_type):
                break
            site_type = ""
        city = _norm_text(cell(row, cols["col_city"]))
        region = _norm_text(cell(row, cols["col_region"]))
        address = _norm_text(cell(row, cols["col_address"]))

        key = name.casefold()
        site = by_key.get(key)
        if site is None:
            site = Site(key, name, site_type, city, region, address)
            by_key[key] = site
            sites.append(site)
        else:
            quality.append(QualityEntry("merged_duplicate", site=name,
                                        detail=f"row {line_no} merged into row {site.rows[0]}",
                                        row=line_no))
            site.type = site.type or site_type
            site.city = site.city or city
            site.region = site.region or region
            site.address = site.address or address
        site.rows.append(line_no)
        present = {n.network for n in site.networks}
        for n in networks:
            if n.network not in present:
                site.networks.append(n)
                present.add(n.network)

    catalog = SiteCatalog(sites, quality, {}, sha,
                          mapping_fingerprint(cfg))
    _build_index(catalog)

    n_listed = sum(1 for s in sites for n in s.networks if n.source == "listed")
    n_gateway = sum(1 for s in sites for n in s.networks if n.source == "gateway")
    qc = catalog.quality_counts()
    catalog.counts = {
        "rows": rows_total,
        "rows_inactive": rows_inactive,
        "rows_skipped": rows_skipped,
        "sites": len(sites),
        "networks": n_listed + n_gateway,
        "networks_listed": n_listed,
        "networks_gateway": n_gateway,
        "corrected": qc["corrected_spacing"] + qc["corrected_host_bits"]
        + qc["swapped_gateway_mask"],
        "discarded": sum(v for k, v in qc.items()
                         if k.startswith("discarded_")),
        "merged": qc["merged_duplicate"],
        "ambiguous": qc["ambiguous_network"],
    }
    return catalog


def _build_index(catalog: SiteCatalog) -> None:
    index: Dict[int, Dict[int, List[Tuple[int, str]]]] = {}
    for si, site in enumerate(catalog.sites):
        for n in site.networks:
            bucket = index.setdefault(n.network.prefixlen, {})
            bucket.setdefault(int(n.network.network_address), []).append((si, n.source))
    catalog.index = index
    catalog.prefix_lengths = sorted(index, reverse=True)

    # Same network declared by different sites: every match on it is ambiguous.
    for plen in catalog.prefix_lengths:
        for net_int, entries in sorted(index[plen].items()):
            names = sorted({catalog.sites[si].name for si, _ in entries})
            if len(names) > 1:
                net = ipaddress.IPv4Network((net_int, plen))
                catalog.quality.append(QualityEntry(
                    "ambiguous_network", site=" / ".join(names), raw=str(net),
                    detail=f"{len(names)} sites"))

    # A gateway-derived network inside another site's listed network wins
    # by longest prefix: make the case visible instead of hiding a rule.
    for si, site in enumerate(catalog.sites):
        for n in site.networks:
            if n.source != "gateway":
                continue
            addr = int(n.network.network_address)
            for plen in catalog.prefix_lengths:
                if plen >= n.network.prefixlen:
                    continue
                mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
                for other, source in index[plen].get(addr & mask, []):
                    if other != si and source == "listed":
                        outer = ipaddress.IPv4Network((addr & mask, plen))
                        catalog.quality.append(QualityEntry(
                            "gateway_more_specific_than_other_site", site=site.name,
                            column="gateway/mask", raw=str(n.network),
                            detail=f"inside {outer} of {catalog.sites[other].name}"))


# --- Validation ------------------------------------------------------------


def validate_catalog(catalog: SiteCatalog, cfg, previous_sites: Optional[int] = None) -> None:
    """Acceptance thresholds. Raises CatalogRejected."""
    n = catalog.counts["sites"]
    if n < cfg.sites_min_sites:
        raise CatalogRejected("too_few_sites", f"{n} usable sites < min_sites {cfg.sites_min_sites}")
    if previous_sites:
        drop = (previous_sites - n) * 100.0 / previous_sites
        if drop > cfg.sites_max_drop_pct:
            raise CatalogRejected(
                "sites_dropped",
                f"{n} usable sites vs {previous_sites} current (-{drop:.0f}% > {cfg.sites_max_drop_pct}%)")


# --- Lookup ----------------------------------------------------------------


def trusted_gate(trusted_value: str, allowed: List[str]) -> bool:
    """True when the row's Trusted Network enables the lookup.

    `trusted_value` is the report string (names joined with ", ").
    """
    value = (trusted_value or "").strip()
    if not value:
        return False
    if not allowed:
        return True
    # Names are joined with ", " and a name may itself contain a comma
    # ("Rome, HQ"): try the whole value, then each ", "-separated part.
    names = [value] + [t.strip() for t in value.split(", ") if t.strip()]
    allowed_cf = {a.casefold() for a in allowed}
    return any(n.casefold() in allowed_cf for n in names)


def _match(catalog: SiteCatalog, ip_int: int) -> List[int]:
    for plen in catalog.prefix_lengths:
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0
        entries = catalog.index[plen].get(ip_int & mask)
        if entries:
            seen = []
            for si, _ in entries:
                if si not in seen:
                    seen.append(si)
            return seen
    return []


def matching_networks(catalog: SiteCatalog, ip_str: str) -> "List[Tuple[Site, SiteNetwork]]":
    """(site, network) pairs of the winning (most specific) prefix, for display."""
    addr = _parse_v4(ip_str or "")
    if addr is None:
        return []
    ip_int = int(addr)
    for plen in catalog.prefix_lengths:
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF if plen else 0
        if catalog.index[plen].get(ip_int & mask):
            return [(site, n) for site in catalog.sites for n in site.networks
                    if n.network.prefixlen == plen
                    and int(n.network.network_address) == ip_int & mask]
    return []


def resolve_ip(catalog: SiteCatalog, ip_str: str) -> LookupResult:
    """Longest-prefix lookup of one IP, without the trusted-network gate."""
    addr = _parse_v4(ip_str or "")
    if addr is None:
        return LookupResult(NO_PRIVATE_IP)
    found = _match(catalog, int(addr))
    if not found:
        return LookupResult(NO_MATCH)
    sites = sorted((catalog.sites[i] for i in found), key=lambda s: s.name.casefold())
    if len(sites) == 1:
        s = sites[0]
        return LookupResult(MATCHED, s.name, s.type, s.city, s.region, [s.name])
    names = [s.name for s in sites]
    types = sorted({s.type for s in sites if s.type})
    cities = {s.city for s in sites}
    regions = {s.region for s in sites}
    return LookupResult(
        AMBIGUOUS, " / ".join(names), " / ".join(types),
        cities.pop() if len(cities) == 1 else "",
        regions.pop() if len(regions) == 1 else "",
        names,
    )


def lookup(ip_str: str, trusted_value: str, catalog: Optional[SiteCatalog], cfg) -> LookupResult:
    """Report rules: trusted-network gate, then longest-prefix match."""
    if catalog is None:
        return LookupResult(CATALOG_UNAVAILABLE)
    if not trusted_gate(trusted_value, cfg.sites_trusted_networks):
        return LookupResult(NOT_TRUSTED)
    return resolve_ip(catalog, ip_str)


# --- Loading the current catalog ------------------------------------------

_cache_lock = threading.Lock()
_cache: Dict[str, tuple] = {}


def current_path(cfg) -> str:
    return os.path.join(cfg.sites_dir, "current.csv")


def load_current(cfg) -> "Tuple[Optional[SiteCatalog], str]":
    """Parse `<sites_dir>/current.csv` with the current mapping.

    Never raises: returns (catalog, "") or (None, reason). Results are cached
    per process on (mtime, size, mapping fingerprint) so the dashboard does
    not reparse on every request.
    """
    path = current_path(cfg)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None, "missing"
    except OSError as exc:
        return None, f"unreadable: {exc.strerror}"
    key = (st.st_mtime_ns, st.st_size, mapping_fingerprint(cfg))
    with _cache_lock:
        hit = _cache.get(path)
        if hit and hit[0] == key:
            return hit[1], ""
    try:
        with open(path, "rb") as f:
            data = f.read()
        catalog = parse_catalog(data, cfg)
    except CatalogRejected as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f"unreadable: {exc.strerror}"
    except Exception as exc:  # never take a report down because of the catalog
        return None, f"error: {exc.__class__.__name__}: {exc}"
    with _cache_lock:
        _cache[path] = (key, catalog)
    return catalog, ""
