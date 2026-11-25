---
date: "2026-11-25"
problem_type: configuration
component: config.py, site_catalog.py, site_fetch.py
symptoms:
  - "delimiter = ;; raised TypeError from csv.reader and aborted the nightly report"
  - "min_prefix_length = sixteen raised ValueError in the report, the trace and the dashboard index"
  - "after a failed archive write, current.csv held the new catalog while status.json described the old one"
root_cause: missing-input-validation
resolution_type: fix
severity: high
tags:
  - configparser
  - fail-safe
  - atomic-write
  - site-enrichment
custom_fields: {}
---

# An optional feature must not be able to break the nightly report

## Problem
`load_current` promised "never raises" and the report promised a broken
catalog "never fails the report", but both only covered *data* errors
(`CatalogRejected`, `OSError`, `csv.Error`). Configuration typos entered in
the installer's advanced prompts raised `TypeError` / `ValueError` from
`csv.reader` or `ConfigParser.getint` and took down report generation, the
log trace endpoint and the dashboard home. Separately, the accept step
replaced `current.csv` before archiving, so an archive failure left the
state files disagreeing.

## Root Cause
Fail-safe boundaries were defined by the exceptions the author expected,
not by the boundary itself. Typed config getters were called on hot paths
that must survive any value. The accept sequence put the irreversible step
(replace current) before a step that can fail (archive).

## Solution
- `Config._sites_int` / `_sites_bool`: invalid values fall back to the
  default; `Config.sites_config_errors()` lists them for `health`,
  `selftest` (`sites.settings`) and `parse_catalog` (`bad_config`).
- `parse_catalog` also catches `TypeError` from `csv.reader`; `load_current`
  ends with a catch-all that returns `(None, "error: ...")`, so rows get
  `catalog_unavailable` and the report still completes.
- Accept order: archive, then `os.replace` into `current.csv`, then write
  `status.json`; archive cleanup runs in its own try and only logs.
- Installer validates delimiter and numeric thresholds in reprompt loops.

## Prevention
- For any optional enrichment in the report path, the boundary function
  must catch broadly and degrade to a marker value; test it with a garbage
  config (`tests/test_site_enrichment.py::test_bad_sites_settings_do_not_fail_report`).
- Read config through tolerant getters in code that serves the dashboard
  or the nightly job; report bad values in health checks instead.
- In multi-step state updates, do every fallible step before the single
  atomic replace that makes the change visible.
