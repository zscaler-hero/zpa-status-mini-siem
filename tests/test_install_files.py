"""install.sh copies every module the installed tools import."""

import os
import re
import subprocess
import sys

from tests.conftest import PROJECT_ROOT


def test_installed_modules_import(tmp_path):
    with open(os.path.join(PROJECT_ROOT, "install.sh"), encoding="utf-8") as f:
        script = f.read()
    loop = re.search(r'    for pyfile in "\$SCRIPT_DIR"/src/\*\.py; do\n.*?\n    done', script, re.S)
    assert loop, "install.sh must copy src/*.py (a fixed list misses new modules)"
    env = dict(os.environ, SCRIPT_DIR=PROJECT_ROOT, INSTALL_DIR=str(tmp_path))
    subprocess.run(["bash", "-c", loop.group(0)], env=env, check=True)
    for entry in ("report_generator", "web_dashboard", "zpa_siem_ctl", "site_cli", "log_trace"):
        r = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(tmp_path)!r}); import {entry}"],
                           capture_output=True, text=True, cwd=str(tmp_path))
        assert r.returncode == 0, (entry, r.stderr[-300:])


def test_raw_log_retention_is_written_to_logrotate(tmp_path):
    """install.sh renders /etc/logrotate.d/zpa with the retention asked, and
    `zpa-siem-ctl logfiles` reads the same value back."""
    with open(os.path.join(PROJECT_ROOT, "install.sh"), encoding="utf-8") as f:
        script = f.read()
    cmd = re.search(r'^sed "s/\^.*rotate.*\n.*logrotate-zpa" > /etc/logrotate\.d/zpa$',
                    script, re.M)
    assert cmd, "install.sh must render the raw logrotate file from config/logrotate-zpa"
    out = tmp_path / "zpa"
    render = cmd.group(0).replace("/etc/logrotate.d/zpa", str(out))
    env = dict(os.environ, SCRIPT_DIR=PROJECT_ROOT, CFG_RAW_RETENTION="90")
    subprocess.run(["bash", "-c", render], env=env, check=True)
    text = out.read_text()
    assert re.search(r"^\s*rotate 90$", text, re.M) and "rotate 30" not in text

    import debug_tools
    assert debug_tools.rotate_count(str(out)) == 90
    assert "raw_retention_days" in script and "raw_log_estimate" in script
