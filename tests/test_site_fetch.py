"""Catalog fetch, acceptance and history (src/site_fetch.py).

The SFTP transport is mocked (`site_fetch._run`); acceptance runs on real
files in a temporary sites_dir.
"""

import base64
import hashlib
import json
import logging
import os
import subprocess
import threading
from datetime import datetime, timedelta

import pytest

import site_catalog as sc
import site_fetch as sf
from config import Config

from tests.conftest import (CATALOG_HEADER, filler_sites, make_catalog_csv, site_row,
                            write_config)

SECRET = "S3ntinel-pw!42"
KEY_ED = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"A" * 32).decode()
KEY_RSA = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"B" * 64).decode()
FP_ED = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(KEY_ED)).digest()).decode().rstrip("=")


def _cfg(tmp_path, **kw):
    values = dict(sftp_host="sftp.example.test", sftp_username="zpa", sftp_port="2222",
                  sftp_remote_path="/out/catalog.csv", sftp_auth="key",
                  sftp_key_file=str(tmp_path / "id_test"), sftp_host_key_mode="pinned",
                  sftp_host_key_fingerprint=FP_ED, fetch_retries="2",
                  fetch_retry_delay_seconds="7")
    values.update(kw)
    (tmp_path / "id_test").write_text("dummy key\n")
    return Config(write_config(tmp_path / "config.ini", tmp_path / "sites", **values))


def _good(n=10):
    return make_catalog_csv(filler_sites(n))


class FakeRun:
    """Stands in for subprocess.run: keyscan + sftp batch scripts."""

    def __init__(self, data=b"", size=None, sftp_fail=None, keys=None, listing=None):
        self.data = data
        self.size = len(data) if size is None else size
        self.sftp_fail = list(sftp_fail or [])
        self.keys = keys if keys is not None else [("ssh-ed25519", KEY_ED)]
        self.listing = listing
        self.calls = []

    def __call__(self, argv, input=None, capture_output=True, text=True, env=None, timeout=None):
        self.calls.append({"argv": list(argv), "input": input, "env": env})
        if argv[0] == "ssh-keyscan":
            out = "".join(f"[{argv[-1]}]:{argv[argv.index("-p") + 1]} {t} {k}\n" for t, k in self.keys)
            return subprocess.CompletedProcess(argv, 0, out, "")
        if self.sftp_fail:
            fail = self.sftp_fail.pop(0)
            if fail == "timeout":
                raise subprocess.TimeoutExpired(argv, timeout)
            return subprocess.CompletedProcess(argv, fail[0], "", fail[1])
        if input.startswith("-ls"):
            listing = self.listing if self.listing is not None else (
                f"-rw-r--r--    1 zpa  zpa  {self.size} Nov 18 23:30 /out/catalog.csv\n")
            return subprocess.CompletedProcess(argv, 0, f"sftp> {input}" + listing, "")
        if input.startswith("get"):
            dest = input.split('"')[3]
            with open(dest, "wb") as f:
                f.write(self.data)
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(input)


class FakePopen:
    """subprocess.Popen stand-in for the `get` batch, backed by a FakeRun.

    `stall` makes the first communicate() time out after the file was
    written, so the size cap check runs while the "transfer" is open.
    """

    def __init__(self, run, argv, env=None, **_kw):
        self.run, self.argv, self.env = run, argv, env
        self.returncode = None
        self.killed = False

    def communicate(self, input=None, timeout=None):
        if self.returncode is None and not self.killed:
            res = self.run(self.argv, input=input, env=self.env, timeout=timeout)
            self.returncode, self._res = res.returncode, res
            if self.run.stall:
                self.run.stall = False
                raise subprocess.TimeoutExpired(self.argv, timeout)
        if self.killed:
            return "", ""
        return self._res.stdout, self._res.stderr

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.fixture
def fake(monkeypatch):
    sleeps = []
    monkeypatch.setattr(sf, "_sleep", sleeps.append)

    def install(stall=False, **kw):
        f = FakeRun(**kw)
        f.sleeps = sleeps
        f.stall = stall
        monkeypatch.setattr(sf, "_run", f)
        monkeypatch.setattr(sf, "_spawn", lambda argv, **k: FakePopen(f, argv, **k))
        return f
    return install


def _sha_current(cfg):
    p = sc.current_path(cfg)
    return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else None


# --- argv (T031) ---------------------------------------------------------------------


def test_argv_password_mode(tmp_path):
    cfg = _cfg(tmp_path, sftp_auth="password", sftp_password=SECRET)
    argv = sf.build_sftp_argv(cfg, "ssh-ed25519")
    assert argv[:5] == ["sshpass", "-e", "sftp", "-o", "BatchMode=no"]
    assert argv.index("BatchMode=no") < argv.index("-b")
    for o in ("PreferredAuthentications=password", "PubkeyAuthentication=no",
              "NumberOfPasswordPrompts=1", "StrictHostKeyChecking=yes",
              "HostKeyAlgorithms=ssh-ed25519", "GlobalKnownHostsFile=/dev/null",
              "HashKnownHosts=no", "UpdateHostKeys=no", "ServerAliveInterval=15"):
        assert o in argv
    assert argv[-4:] == ["-b", "-", "--", "zpa@sftp.example.test"]
    assert argv[argv.index("-P") + 1] == "2222"
    assert SECRET not in " ".join(argv)
    assert "-F" not in argv
    assert sf.build_env(cfg)["SSHPASS"] == SECRET


def test_argv_key_mode(tmp_path):
    cfg = _cfg(tmp_path)
    argv = sf.build_sftp_argv(cfg)
    assert argv[0] == "sftp" and "sshpass" not in argv
    assert "BatchMode=yes" in argv and "IdentitiesOnly=yes" in argv
    assert argv[argv.index("-i") + 1] == cfg.sites_sftp_key_file
    assert "SSHPASS" not in sf.build_env(cfg)


def test_argv_tofu_and_rsa(tmp_path):
    assert "StrictHostKeyChecking=accept-new" in sf.build_sftp_argv(
        _cfg(tmp_path, sftp_host_key_mode="tofu"))
    assert "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256" in sf.build_sftp_argv(
        _cfg(tmp_path), "ssh-rsa")


# --- Host keys (T032) -------------------------------------------------------------------


def test_pinned_keeps_only_matching_key(tmp_path, fake):
    cfg = _cfg(tmp_path)
    fake(keys=[("ssh-rsa", KEY_RSA), ("ssh-ed25519", KEY_ED)])
    sf.ensure_dirs(cfg)
    assert sf.ensure_known_hosts(cfg) == "ssh-ed25519"
    kh = (tmp_path / "sites" / "known_hosts").read_text().split()
    assert kh == ["[sftp.example.test]:2222", "ssh-ed25519", KEY_ED]
    assert oct(os.stat(tmp_path / "sites" / "known_hosts").st_mode & 0o777) == "0o600"


def test_pinned_fails_closed(tmp_path, fake):
    cfg = _cfg(tmp_path)
    fake(keys=[("ssh-rsa", KEY_RSA)])
    sf.ensure_dirs(cfg)
    with pytest.raises(sf.FetchError) as exc:
        sf.ensure_known_hosts(cfg)
    assert exc.value.reason == "host_key_mismatch" and not exc.value.transient
    assert not (tmp_path / "sites" / "known_hosts").exists()


def test_pin_without_prefix_and_padding(tmp_path, fake):
    cfg = _cfg(tmp_path, sftp_host_key_fingerprint=FP_ED.split(":", 1)[1] + "=")
    fake()
    sf.ensure_dirs(cfg)
    assert sf.ensure_known_hosts(cfg) == "ssh-ed25519"


def test_existing_known_hosts_skips_scan(tmp_path, fake):
    cfg = _cfg(tmp_path)
    f = fake()
    sf.ensure_dirs(cfg)
    sf.ensure_known_hosts(cfg)
    sf.ensure_known_hosts(cfg)
    assert sum(c["argv"][0] == "ssh-keyscan" for c in f.calls) == 1


def test_tofu_does_not_scan(tmp_path, fake):
    f = fake()
    assert sf.ensure_known_hosts(_cfg(tmp_path, sftp_host_key_mode="tofu")) is None
    assert f.calls == []


@pytest.mark.parametrize("stderr,reason,transient", [
    ("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @", "host_key_changed", False),
    ("Host key verification failed.", "host_key_mismatch", False),
    ("zpa@host: Permission denied (password).", "auth_failed", False),
    ("ssh: connect to host x port 22: Connection refused", "connect_failed", True),
    ('File "/out/catalog.csv" not found.', "remote_not_found", False),
    ("weird", "transfer_failed", True),
])
def test_error_classification(tmp_path, stderr, reason, transient):
    err = sf._classify(255, stderr, _cfg(tmp_path))
    assert (err.reason, err.transient) == (reason, transient)


# --- Remote discovery (T036) ----------------------------------------------------------------


def test_ls_parsing():
    out = ("sftp> -ls -lt \"/out/Net*.csv\"\n"
           "-rw-r--r--    1 u g   2048 Nov 19 23:30 /out/Network 2.csv\n"
           "-rw-r--r--    1 u g   1024 Nov 18 23:30 /out/Network 1.csv\n")
    assert sf.parse_ls_long(out) == [("/out/Network 2.csv", 2048), ("/out/Network 1.csv", 1024)]


def test_pattern_picks_newest(tmp_path, fake):
    cfg = _cfg(tmp_path, sftp_remote_path="/out", sftp_remote_pattern="Net*.csv")
    f = fake(listing="-rw-r--r-- 1 u g 99 Nov 19 23:30 /out/Net-2.csv\n"
                     "-rw-r--r-- 1 u g 88 Nov 18 23:30 /out/Net-1.csv\n")
    sf.ensure_dirs(cfg)
    assert sf.remote_stat(cfg) == ("/out/Net-2.csv", 99)
    assert f.calls[-1]["input"] == '-ls -lnt "/out/Net*.csv"\n'


def test_no_match_is_remote_not_found(tmp_path, fake):
    fake(listing="")
    with pytest.raises(sf.FetchError) as exc:
        sf.remote_stat(_cfg(tmp_path))
    assert exc.value.reason == "remote_not_found"


@pytest.mark.parametrize("bad", ['/out/a".csv', "/out/a\n.csv"])
def test_bad_remote_path_rejected_before_any_call(tmp_path, fake, bad):
    f = fake(data=_good())
    cfg = _cfg(tmp_path)
    cfg._parser.set("sites", "sftp_remote_path", bad)   # a newline cannot come from the ini
    res = sf.fetch(cfg)
    assert res["outcome"] == "failed" and res["reason"] == "bad_config"
    assert f.calls == []


def test_remote_too_large_not_downloaded(tmp_path, fake):
    cfg = _cfg(tmp_path, max_file_mb="1")
    f = fake(data=_good(), size=2 * 1024 * 1024)
    res = sf.fetch(cfg)
    assert res["reason"] == "too_large"
    assert not any((c["input"] or "").startswith("get") for c in f.calls)


# --- Acceptance and fault injection (T033, T034) ---------------------------------------------


def _import(cfg, tmp_path, data, name="in.csv"):
    p = tmp_path / name
    p.write_bytes(data)
    with sf.StateLock(cfg):
        return sf.accept_file(str(p), "import", cfg)


BAD_INPUTS = {
    "missing_column": make_catalog_csv(
        [dict(site_row("A", "10.1.1.0/24"), nome="A")],
        header=["nome" if h == "site_name" else h for h in CATALOG_HEADER]),
    "encoding": _good() + b"\x81\n",
    "empty": b"",
    "too_few_sites": make_catalog_csv(filler_sites(2)),
}


@pytest.mark.parametrize("reason", sorted(BAD_INPUTS))
def test_rejected_inputs_keep_current(tmp_path, reason):
    cfg = _cfg(tmp_path)
    assert _import(cfg, tmp_path, _good())["outcome"] == "accepted"
    before = _sha_current(cfg)
    res = _import(cfg, tmp_path, BAD_INPUTS[reason], "bad.csv")
    assert (res["outcome"], res["reason"]) == ("rejected", reason)
    assert _sha_current(cfg) == before
    status = sf.read_status(cfg)
    assert status["attempts"][0]["reason"] == reason
    assert status["current"]["source_sha256"] == before
    assert os.listdir(tmp_path / "sites" / "incoming") == []


def test_truncated_file_rejected_as_drop(tmp_path):
    cfg = _cfg(tmp_path)
    full = _good(20)
    _import(cfg, tmp_path, full)
    before = _sha_current(cfg)
    res = _import(cfg, tmp_path, full[: len(full) // 3], "cut.csv")
    assert res["reason"] == "sites_dropped" and _sha_current(cfg) == before


def test_oversized_rejected(tmp_path):
    cfg = _cfg(tmp_path, max_file_mb="0")
    res = _import(cfg, tmp_path, _good())
    assert (res["outcome"], res["reason"]) == ("rejected", "too_large")
    assert _sha_current(cfg) is None


def test_unchanged_and_new_versions(tmp_path):
    cfg = _cfg(tmp_path)
    t0 = datetime(2026, 11, 1, 23, 30, tzinfo=cfg.timezone)
    p = tmp_path / "a.csv"
    p.write_bytes(_good())
    with sf.StateLock(cfg):
        assert sf.accept_file(str(p), "import", cfg, now=t0)["outcome"] == "accepted"
        t1 = t0 + timedelta(days=1)
        assert sf.accept_file(str(p), "import", cfg, now=t1)["outcome"] == "unchanged"
    st = sf.read_status(cfg)
    assert st["current"]["accepted_at"] == t0.isoformat()
    assert st["current"]["checked_at"] == t1.isoformat()
    sha = st["current"]["source_sha256"]
    assert os.listdir(tmp_path / "sites" / "archive") == [f"20261101T233000_{sha[:8]}.csv"]
    p.write_bytes(_good(11))
    with sf.StateLock(cfg):
        assert sf.accept_file(str(p), "import", cfg, now=t0 + timedelta(days=2))["outcome"] == "accepted"
    assert len(os.listdir(tmp_path / "sites" / "archive")) == 2


def test_attempts_capped(tmp_path):
    cfg = _cfg(tmp_path)
    p = tmp_path / "a.csv"
    p.write_bytes(_good())
    with sf.StateLock(cfg):
        for _ in range(sf.MAX_ATTEMPTS + 5):
            sf.accept_file(str(p), "import", cfg)
    assert len(sf.read_status(cfg)["attempts"]) == sf.MAX_ATTEMPTS


def test_second_writer_is_busy(tmp_path):
    cfg = _cfg(tmp_path)
    with sf.StateLock(cfg):
        with pytest.raises(sf.Busy):
            with sf.StateLock(cfg):
                pass


# --- Fetch and retries (T035, T035b) ---------------------------------------------------------


def test_fetch_accepts(tmp_path, fake):
    cfg = _cfg(tmp_path)
    fake(data=_good())
    res = sf.fetch(cfg)
    assert res["outcome"] == "accepted" and res["source_name"] == "catalog.csv"
    assert _sha_current(cfg) == hashlib.sha256(_good()).hexdigest()


def test_dry_run_changes_nothing(tmp_path, fake):
    cfg = _cfg(tmp_path)
    fake(data=_good())
    res = sf.fetch(cfg, dry_run=True)
    assert res["outcome"] == "valid"
    assert _sha_current(cfg) is None and sf.read_status(cfg)["attempts"] == []


def test_transport_errors_retried(tmp_path, fake):
    cfg = _cfg(tmp_path)
    f = fake(data=_good(), sftp_fail=["timeout", (255, "Connection refused")])
    res = sf.fetch(cfg)
    assert res["outcome"] == "accepted"
    assert f.sleeps == [7, 7]


def test_retries_exhausted(tmp_path, fake):
    cfg = _cfg(tmp_path)
    f = fake(data=_good(), sftp_fail=["timeout"] * 3)
    res = sf.fetch(cfg)
    assert (res["outcome"], res["reason"]) == ("failed", "timeout")
    assert len(f.sleeps) == 2


def test_no_retry_flag(tmp_path, fake):
    f = fake(data=_good(), sftp_fail=["timeout"])
    assert sf.fetch(_cfg(tmp_path), retry=False)["reason"] == "timeout"
    assert f.sleeps == []


def test_validation_failure_not_retried(tmp_path, fake):
    f = fake(data=make_catalog_csv(filler_sites(1)))
    res = sf.fetch(_cfg(tmp_path))
    assert res["reason"] == "too_few_sites" and f.sleeps == []


def test_auth_failure_not_retried(tmp_path, fake):
    f = fake(sftp_fail=[(5, "Permission denied")])
    res = sf.fetch(_cfg(tmp_path, sftp_auth="password", sftp_password=SECRET))
    assert res["reason"] == "auth_failed" and f.sleeps == []


def test_password_never_leaks(tmp_path, fake, caplog):
    cfg = _cfg(tmp_path, sftp_auth="password", sftp_password=SECRET)
    f = fake(sftp_fail=[(255, f"debug: echo {SECRET} Connection refused")] * 3)
    with caplog.at_level(logging.DEBUG):
        res = sf.fetch(cfg)
    assert res["outcome"] == "failed"
    assert SECRET not in caplog.text
    assert SECRET not in json.dumps(res)
    assert SECRET not in (tmp_path / "sites" / "status.json").read_text()
    for c in f.calls:
        assert SECRET not in " ".join(c["argv"]) and SECRET not in (c["input"] or "")


# --- History and rollback --------------------------------------------------------------------


def test_history_rollback_and_cleanup(tmp_path):
    cfg = _cfg(tmp_path, archive_retention_days="30")
    base = datetime(2026, 9, 1, 23, 30, tzinfo=cfg.timezone)
    p = tmp_path / "v.csv"
    shas = []
    with sf.StateLock(cfg):
        for i, days in enumerate((0, 10, 20, 60)):
            p.write_bytes(_good(10 + i))
            sf.accept_file(str(p), "import", cfg, now=base + timedelta(days=days))
            shas.append(hashlib.sha256(p.read_bytes()).hexdigest())
    # At day 60 the cutoff is day 30: days 0 and 10 are deleted, day 20 is
    # kept as the newest version older than the cutoff.
    versions = [v["sha8"] for v in sf.history(cfg)]
    assert versions == [shas[3][:8], shas[2][:8]]
    with sf.StateLock(cfg):
        res = sf.rollback(cfg, shas[2][:8])
    assert res["outcome"] == "accepted" and res["source_name"].startswith("archive/")
    assert _sha_current(cfg) == shas[2]
    assert sf.history(cfg)[0]["current"]
    with pytest.raises(sf.FetchError):
        sf.rollback(cfg, "deadbeef")


def test_staleness(tmp_path):
    cfg = _cfg(tmp_path, max_age_days="7")
    assert sf.staleness(cfg)["state"] == "missing"
    t0 = datetime(2026, 11, 1, 23, 30, tzinfo=cfg.timezone)
    p = tmp_path / "a.csv"
    p.write_bytes(_good())
    with sf.StateLock(cfg):
        sf.accept_file(str(p), "import", cfg, now=t0)
    assert sf.staleness(cfg, now=t0 + timedelta(days=3))["state"] == "ok"
    assert sf.staleness(cfg, now=t0 + timedelta(days=8))["state"] == "stale"


def test_rollback_refused_when_invalid_under_current_mapping(tmp_path):
    cfg = _cfg(tmp_path)
    p = tmp_path / "v.csv"
    with sf.StateLock(cfg):
        p.write_bytes(_good(10))
        sf.accept_file(str(p), "import", cfg, now=datetime(2026, 11, 1, tzinfo=cfg.timezone))
        old = hashlib.sha256(p.read_bytes()).hexdigest()
        p.write_bytes(_good(11))
        sf.accept_file(str(p), "import", cfg, now=datetime(2026, 11, 2, tzinfo=cfg.timezone))
    before = _sha_current(cfg)
    cfg._parser.set("sites", "min_sites", "50")
    with sf.StateLock(cfg):
        res = sf.rollback(cfg, old[:8])
    assert (res["outcome"], res["reason"]) == ("rejected", "too_few_sites")
    assert _sha_current(cfg) == before


def test_permission_denied_classification(tmp_path):
    cfg = _cfg(tmp_path)
    assert sf._classify(255, "zpa@h: Permission denied (publickey).", cfg).reason == "auth_failed"
    err = sf._classify(1, 'remote open("/out/catalog.csv"): Permission denied', cfg)
    assert err.reason == "remote_permission" and not err.transient


@pytest.mark.parametrize("value", ["-oProxyCommand=sh", "zpa user", "a@b"])
def test_target_option_injection_refused(tmp_path, value):
    cfg = _cfg(tmp_path, sftp_username=value)
    with pytest.raises(sf.FetchError) as exc:
        sf.check_config(cfg)
    assert exc.value.reason == "bad_config"


def test_remote_bad_name_refused(tmp_path, fake):
    cfg = _cfg(tmp_path, sftp_remote_path="/out", sftp_remote_pattern="*.csv")
    fake(listing="-rw-r--r--    1 zpa  zpa  10 Nov 18 23:30 cat*\\.csv\n")
    with pytest.raises(sf.FetchError) as exc:
        sf.remote_stat(cfg)
    assert exc.value.reason == "remote_bad_name" and not exc.value.transient


def test_too_large_is_rejected(tmp_path, fake):
    cfg = _cfg(tmp_path, max_file_mb="1")
    fake(data=_good(), size=5 * 1024 * 1024)
    with sf.StateLock(cfg):
        res = sf.fetch(cfg)
    assert (res["outcome"], res["reason"]) == ("rejected", "too_large")


def test_scrub_masks_password_with_spaces(tmp_path):
    secret = "pa  ss word"
    cfg = _cfg(tmp_path, sftp_auth="password", sftp_password=secret)
    assert secret not in sf._scrub("x" * 230 + secret + " tail", cfg)
    assert "***" in sf._scrub("bad " + secret, cfg)


def test_failed_archive_leaves_current_consistent(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    p = tmp_path / "v.csv"
    p.write_bytes(_good(10))
    with sf.StateLock(cfg):
        sf.accept_file(str(p), "import", cfg)
    before = _sha_current(cfg)

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(sf, "_archive", boom)
    p.write_bytes(_good(11))
    with sf.StateLock(cfg):
        res = sf.accept_file(str(p), "import", cfg)
    assert res["outcome"] == "failed" and _sha_current(cfg) == before
    assert sf.read_status(cfg)["current"]["source_sha256"] == before


def test_bad_settings_reported_not_raised(tmp_path):
    cfg = _cfg(tmp_path, max_age_days="seven", delimiter="semicolon")
    assert cfg.sites_max_age_days == 7
    errors = cfg.sites_config_errors()
    assert any("max_age_days" in e for e in errors) and any("delimiter" in e for e in errors)
    assert sc.load_current(cfg)[0] is None


def test_download_killed_when_server_lies_about_size(tmp_path, fake):
    cfg = _cfg(tmp_path, max_file_mb="1")
    f = fake(data=b"x" * (2 * 1024 * 1024), size=100, stall=True)
    with sf.StateLock(cfg):
        res = sf.fetch(cfg, retry=False)
    assert (res["outcome"], res["reason"]) == ("rejected", "too_large")
    assert not os.listdir(tmp_path / "sites" / "incoming")
    assert f.calls[-1]["input"].startswith("get")


def test_listing_uses_client_formatted_long_names(tmp_path, fake):
    cfg = _cfg(tmp_path)
    f = fake(data=_good())
    sf.remote_stat(cfg)
    assert f.calls[-1]["input"].startswith('-ls -ln "/out/catalog.csv"')


def test_known_host_of_another_host_triggers_rescan(tmp_path, fake):
    cfg = _cfg(tmp_path)
    (tmp_path / "sites").mkdir(exist_ok=True)
    (tmp_path / "sites" / "known_hosts").write_text(f"[old.example.test]:2222 ssh-ed25519 {KEY_ED}\n")
    f = fake()
    assert sf.ensure_known_hosts(cfg) == "ssh-ed25519"
    assert any(c["argv"][0] == "ssh-keyscan" for c in f.calls)
    assert (tmp_path / "sites" / "known_hosts").read_text().startswith("[sftp.example.test]:2222 ")


def test_unchanged_file_revalidated_with_current_settings(tmp_path):
    cfg = _cfg(tmp_path)
    p = tmp_path / "v.csv"
    p.write_bytes(_good(10))
    with sf.StateLock(cfg):
        assert sf.accept_file(str(p), "import", cfg)["outcome"] == "accepted"
        cfg._parser.set("sites", "min_sites", "50")
        res = sf.accept_file(str(p), "import", cfg)
    assert (res["outcome"], res["reason"]) == ("rejected", "too_few_sites")


def test_fetch_records_local_io_error(tmp_path, fake, monkeypatch):
    cfg = _cfg(tmp_path)
    fake(data=_good())

    def boom(cfg):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr(sf, "ensure_known_hosts", boom)
    with sf.StateLock(cfg):
        res = sf.fetch(cfg, retry=False)
    assert (res["outcome"], res["reason"]) == ("failed", "io_error")
    assert sf.read_status(cfg)["attempts"][0]["reason"] == "io_error"


def test_connection_closed_alone_is_not_retried(tmp_path):
    cfg = _cfg(tmp_path)
    err = sf._classify(255, "Connection closed by 192.0.2.1 port 22", cfg)
    assert err.reason == "connect_failed" and not err.transient
    err = sf._classify(255, "kex_exchange_identification: Connection closed by remote host", cfg)
    assert err.transient


def test_retry_settings_bounded(tmp_path):
    cfg = _cfg(tmp_path, fetch_retries="99", sftp_timeout="9999", fetch_retry_delay_seconds="99999")
    assert (cfg.sites_fetch_retries, cfg.sites_sftp_timeout, cfg.sites_fetch_retry_delay) == (10, 300, 1800)
