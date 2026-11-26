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
