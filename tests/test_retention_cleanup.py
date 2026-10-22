"""Tests for the retention cleanup in report_generator.

Regression: regenerating a day older than the retention window used to
delete the report right after writing it.
"""

import os
from datetime import datetime, timedelta

from report_generator import cleanup_old_reports


def _touch(directory, name):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("x")
    return path


def test_old_reports_removed_recent_kept(tmp_path):
    old = (datetime.now() - timedelta(days=200)).strftime("%Y-%m-%d")
    recent = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    old_file = _touch(tmp_path, f"zpa-report-{old}.xlsx")
    recent_file = _touch(tmp_path, f"zpa-report-{recent}.csv")

    cleanup_old_reports(str(tmp_path), 180)

    assert not os.path.exists(old_file)
    assert os.path.exists(recent_file)


def test_keep_date_survives_even_if_beyond_retention(tmp_path):
    old = (datetime.now() - timedelta(days=200)).strftime("%Y-%m-%d")
    other_old = (datetime.now() - timedelta(days=201)).strftime("%Y-%m-%d")
    kept = [
        _touch(tmp_path, f"zpa-report-{old}{ext}")
        for ext in (".xlsx", ".csv", ".json", ".summary.json")
    ]
    removed = _touch(tmp_path, f"zpa-report-{other_old}.json")

    cleanup_old_reports(str(tmp_path), 180, keep_date=old)

    assert all(os.path.exists(p) for p in kept)
    assert not os.path.exists(removed)


def test_zero_retention_disables_cleanup(tmp_path):
    old = (datetime.now() - timedelta(days=999)).strftime("%Y-%m-%d")
    path = _touch(tmp_path, f"zpa-report-{old}.xlsx")

    cleanup_old_reports(str(tmp_path), 0)

    assert os.path.exists(path)
