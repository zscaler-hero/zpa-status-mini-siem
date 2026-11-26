"""Runtime options of the site enrichment, changed from the dashboard or the CLI.

`[sites] enabled` in config.ini says whether the feature is set up at all.
Two choices can then change without touching config.ini:

  enrich        the nightly (and on-demand) run also writes the enriched
                report `<name>.sites.xlsx` / `.sites.csv` next to the
                standard one, which never changes
  share_report  which of the two the share upload sends: standard or sites

They live in `<sites_dir>/options.json`. While that file does not exist the
values come from config.ini (`report_enrichment`, `share_report`). A file
that cannot be read or holds unexpected values falls back to config.ini
field by field, so a broken file never stops the report.
"""

import json
import os
from datetime import datetime
from typing import Optional

from config import SHARE_REPORT_VARIANTS
from site_fetch import write_atomic

OPTIONS_FILE = "options.json"


def _path(cfg) -> str:
    return os.path.join(cfg.sites_dir, OPTIONS_FILE)


def _read_file(cfg) -> dict:
    try:
        with open(_path(cfg), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def get(cfg) -> dict:
    """Effective options, with where each value comes from."""
    data = _read_file(cfg)
    enrich = data.get("enrich")
    share = data.get("share_report")
    from_file_enrich = isinstance(enrich, bool)
    from_file_share = share in SHARE_REPORT_VARIANTS
    return {
        "enrich": enrich if from_file_enrich else cfg.sites_report_enrichment,
        "share_report": share if from_file_share else cfg.sites_share_report,
        "source": "options.json" if (from_file_enrich or from_file_share) else "config.ini",
        "changed_at": str(data.get("changed_at") or "") if from_file_enrich or from_file_share else "",
        "changed_by": str(data.get("changed_by") or "") if from_file_enrich or from_file_share else "",
    }


def enrichment_active(cfg) -> bool:
    """True when the run must write the enriched report variant."""
    return cfg.sites_enabled and get(cfg)["enrich"]


def share_variant(cfg) -> str:
    """Variant the share upload sends; standard whenever enrichment is off."""
    if not enrichment_active(cfg):
        return "standard"
    return get(cfg)["share_report"]


def set_options(cfg, by: str, enrich: Optional[bool] = None,
                share_report: Optional[str] = None) -> dict:
    """Change one or both options; return the new effective values."""
    if share_report is not None and share_report not in SHARE_REPORT_VARIANTS:
        raise ValueError(f"share_report must be one of {', '.join(SHARE_REPORT_VARIANTS)}")
    current = get(cfg)
    data = {
        "enrich": current["enrich"] if enrich is None else bool(enrich),
        "share_report": current["share_report"] if share_report is None else share_report,
        "changed_at": datetime.now(cfg.timezone).replace(microsecond=0).isoformat(),
        "changed_by": by,
    }
    os.makedirs(cfg.sites_dir, mode=0o750, exist_ok=True)
    write_atomic(_path(cfg), json.dumps(data, indent=2).encode("utf-8"))
    return get(cfg)


def reset(cfg) -> dict:
    """Drop options.json: config.ini values apply again."""
    try:
        os.unlink(_path(cfg))
    except FileNotFoundError:
        pass
    return get(cfg)
