# Critical Patterns

Recurring patterns promoted from individual solutions.

---

## Validate every value that crosses a trust boundary, where it is used

**Promoted from**:
- [Bash eval and string interpolation in installers](../security/2026-04-01-bash-eval-command-injection.md)
- [An optional feature must not be able to break the nightly report](../architecture/2026-11-25-optional-feature-must-not-break-report.md)
- [Third-party catalog values written into reports](../security/2026-11-25-third-party-catalog-values-in-reports.md)

**Severity**: critical
**Applies to**: install.sh, config.py, every reader of an external file (network catalog, options.json, status.json, raw logs), report writers (Excel, CSV, HTML)

### Problem
Three times, a value nobody validated reached a place where its form had a meaning: an installer answer inside `eval` or `python3 -c` (code), a typo in `[sites]` inside `int()` or `csv.reader` (an exception that stopped the nightly report), a catalog cell starting with `=` inside Excel (a live formula). The input looked like "just data" where it was read, and became code, control flow or markup where it was written.

### Solution
- Shell: no `eval`; `printf -v` for indirect assignment; values reach Python through the environment or stdin, never through string interpolation (`INI_FILE="$f" python3 -c "...os.environ['INI_FILE']..."`).
- Config and state files: tolerant getters with a default and a list of errors (`Config._sites_int`, `sites_config_errors`, `site_options.get` falls back field by field); health and selftest report the bad value, the nightly job keeps running.
- External file contents: strip control characters at parse time; encode per output format (Excel `data_type` forced to text, CSV `'` prefix for `= + - @`, Jinja autoescape and `textContent` in the dashboard).
- Boundary functions of optional features catch broadly and degrade to a marker (`catalog_unavailable`) instead of raising.

### Detection
- `grep -n "eval \|python3 -c \".*'\\$" install.sh` returns nothing.
- Every new config key has a garbage-value test showing the report still completes.
- Every new source feeding a report column has a `=HYPERLINK(...)` test on each output format.
- A file read from `sites_dir` or `output_dir` is never trusted to have the expected types: check `isinstance` / enum membership before use.
