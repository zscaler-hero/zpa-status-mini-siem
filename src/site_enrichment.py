"""Site enrichment of consolidated report rows.

Runs on the final rows returned by `build_sessions` (after merge and
annotation), so the streaming pipeline and the consolidation logic are
untouched. When the feature is disabled nothing here is called and the
report keeps its previous columns byte for byte.
"""

from typing import Dict, List, Optional

import site_catalog
from site_catalog import CATALOG_UNAVAILABLE, LookupResult, MATCHED, AMBIGUOUS

SITE_COLUMNS = [
    "Site",          # site name; candidates joined with " / " when ambiguous
    "Site Type",
    "Site City",
    "Site Region",
    "Site Match",    # matched / ambiguous / no_match / no_private_ip / not_trusted / catalog_unavailable
    "Other Sites",   # sites of the row's other private IPs (merged sessions)
]


# The enriched report variant: `<name>.sites.xlsx` / `<name>.sites.csv`.
# The standard `<name>.xlsx` / `.csv` keep the standard columns only.
SITES_SUFFIX = ".sites"

# These columns carry a catalog value unchanged, so the enriched report
# labels them with the catalog's own header (col_site_name, col_city,
# col_region). Site Type is derived from several columns and keeps its name.
_CATALOG_HEADER_OF = {
    "Site": "sites_col_site_name",
    "Site City": "sites_col_city",
    "Site Region": "sites_col_region",
}


def site_labels(cfg, base_columns: list) -> Dict[str, str]:
    """Header label of each site column.

    A catalog header that is empty, or equal (ignoring case) to another
    column of the report, keeps the fixed name: two columns called "City"
    would be ambiguous in Excel.
    """
    labels = {c: c for c in SITE_COLUMNS}
    taken = {c.casefold() for c in base_columns} | {
        c.casefold() for c in SITE_COLUMNS if c not in _CATALOG_HEADER_OF}
    for col, attr in _CATALOG_HEADER_OF.items():
        header = (getattr(cfg, attr) or "").strip()
        if header and header.casefold() not in taken:
            labels[col] = header
        taken.add(labels[col].casefold())
    return labels


def _apply(row: dict, res: LookupResult, other_sites: List[str]) -> None:
    row["Site"] = res.site
    row["Site Type"] = res.site_type
    row["Site City"] = res.city
    row["Site Region"] = res.region
    row["Site Match"] = res.outcome
    row["Other Sites"] = ", ".join(other_sites)
    row["_site_candidates"] = list(res.candidates)
    row["_other_sites"] = list(other_sites)


def enrich_sessions(sessions: list, catalog: Optional["site_catalog.SiteCatalog"],
                    cfg) -> Dict[str, int]:
    """Add the site fields to every row in place; return outcome counts."""
    counts = {o: 0 for o in site_catalog.OUTCOMES}
    cache: Dict[str, LookupResult] = {}
    allowed = cfg.sites_trusted_networks

    def resolve(ip: str) -> LookupResult:
        res = cache.get(ip)
        if res is None:
            res = site_catalog.resolve_ip(catalog, ip)
            cache[ip] = res
        return res

    for row in sessions:
        if catalog is None:
            res = LookupResult(CATALOG_UNAVAILABLE)
            others: List[str] = []
        elif not site_catalog.trusted_gate(row.get("Trusted Network", ""), allowed):
            res = LookupResult(site_catalog.NOT_TRUSTED)
            others = []
        else:
            res = resolve(row.get("Main Private IP", ""))
            main_names = set(res.candidates)
            found = set()
            for ip in row.get("Other Private IPs", "").split(", "):
                if not ip:
                    continue
                other = resolve(ip)
                if other.outcome in (MATCHED, AMBIGUOUS):
                    found.update(n for n in other.candidates if n not in main_names)
            others = sorted(found, key=str.casefold)
        counts[res.outcome] += 1
        _apply(row, res, others)
    return counts


def site_names_of_json_row(row: dict) -> List[str]:
    """Names a JSON report row can be found by (candidates and other sites)."""
    return list(row.get("site_candidates") or []) + list(row.get("other_sites") or [])


def site_json_fields(s: dict) -> dict:
    """JSON keys of an enriched row (report JSON and log trace views)."""
    return {
        "site": s["Site"],
        "site_type": s["Site Type"],
        "site_city": s["Site City"],
        "site_region": s["Site Region"],
        "site_match": s["Site Match"],
        "other_sites": list(s.get("_other_sites", [])),
        "site_candidates": list(s.get("_site_candidates", [])),
    }
