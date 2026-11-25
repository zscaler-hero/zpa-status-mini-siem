---
date: "2026-11-25"
problem_type: security-vulnerability
component: report_generator.py, site_catalog.py
symptoms:
  - "A catalog cell such as =HYPERLINK(...) would become a live formula in the daily Excel/CSV"
  - "ANSI escape sequences in catalog values reach root's terminal through zpa-siem-ctl"
root_cause: missing-input-validation
resolution_type: fix
severity: medium
tags:
  - csv-injection
  - formula-injection
  - openpyxl
  - untrusted-input
  - site-enrichment
custom_fields: {}
---

# Third-party catalog values written into reports (formula injection)

## Problem
Site enrichment copies site name, type, city and region from a customer CSV
(fetched by SFTP) into every report row. Until then report values came only
from ZPA logs. A value starting with `=` is stored by openpyxl as a formula,
and a CSV cell starting with `=`, `+`, `-` or `@` is evaluated by
spreadsheet programs: a hostile or careless catalog row could exfiltrate
neighbouring cells (username, IP) via `HYPERLINK`, in files analysts open
daily.

## Root Cause
The writers trusted every value as plain data, and the catalog parser only
normalized whitespace. A new upstream source changed the trust boundary
without a matching output encoding step.

## Solution
- Excel (`generate_excel`): after `WriteOnlyCell(ws, value=v)`, if openpyxl
  inferred `data_type == "f"` set it back to `"s"`. Displayed text is
  unchanged, so legacy output is unaffected.
- CSV (`generate_csv`): for the site columns only, a value starting with
  `= + - @ \t \r` gets a leading `'`. Legacy columns are untouched to keep
  the byte-identical guarantee when the feature is off.
- Parser (`_norm_text`): C0/C1 control characters become spaces; quality
  `raw` values are stripped the same way and cut to 200 characters.
- JSON and dashboard keep the original value (Jinja autoescape, `tojson`
  in single-quoted attributes, DOM built with `textContent`).

## Prevention
- Whenever a new external source feeds report columns, add an output
  encoding step per format (Excel type, CSV prefix, HTML escape) and a test
  with a `=HYPERLINK(...)` value (`tests/test_site_enrichment.py::test_formula_values_are_neutralized`).
- Strip control characters at parse time for anything printed by the CLI.
