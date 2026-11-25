"""Network catalog fetch, acceptance and history.

The catalog is downloaded with the system OpenSSH `sftp` binary in batch
mode (no Python SSH dependency, works with chroot/internal-sftp accounts).
A file only becomes `current.csv` after it parsed and passed the
acceptance thresholds; on any failure the previous catalog stays in use.

State directory (`[sites] sites_dir`):

    current.csv     accepted catalog, byte copy of the source file
    status.json     current summary + last attempts (display data)
    known_hosts     dedicated host keys for the SFTP source
    incoming/       download staging (same filesystem as current.csv)
    archive/        YYYYMMDDTHHMMSS_<sha8>.csv, one per distinct content
    .lock           flock serializing every state writer

Credentials: the SFTP password travels only in the SSHPASS environment
variable of the child process (`sshpass -e`). It never appears in argv,
log lines, exception messages or status.json.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta
from typing import List, Optional, Tuple

import site_catalog as sc
from app_logger import get_logger

log = get_logger(__name__)

STATUS_FILE = "status.json"
LOCK_FILE = ".lock"
KNOWN_HOSTS = "known_hosts"
MAX_ATTEMPTS = 30
ARCHIVE_RE = re.compile(r"^(\d{8}T\d{6})_([0-9a-f]{8})\.csv$")

# Test seams: patched by tests/test_site_fetch.py.
_run = subprocess.run
_spawn = subprocess.Popen
_sleep = time.sleep
_POLL_SECONDS = 0.5

# OpenSSH host key type -> HostKeyAlgorithms value. RSA keys are offered
# with SHA-2 signatures (ssh-rsa/SHA-1 is disabled by RHEL crypto policies).
_HOSTKEY_ALGOS = {
    "ssh-ed25519": "ssh-ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "ssh-rsa": "rsa-sha2-512,rsa-sha2-256",
}


class FetchError(Exception):
    """Transport or remote error. `transient` errors are retried."""

    def __init__(self, reason: str, detail: str = "", transient: bool = False):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.transient = transient


class Busy(Exception):
    """Another process holds the state lock."""


# --- Paths and small helpers --------------------------------------------------


def _path(cfg, *parts) -> str:
    return os.path.join(cfg.sites_dir, *parts)


def _now(cfg) -> datetime:
    return datetime.now(cfg.timezone).replace(microsecond=0)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_remote_text(value: str, what: str) -> None:
    """Remote paths go inside double quotes in an sftp batch script."""
    if any(c in value for c in ('"', "\\", "\n", "\r")):
        raise FetchError("bad_config", f"{what} must not contain quotes, backslashes "
                                       "or line breaks")


# A file name chosen by the server ends up quoted in a `get` command: no
# quoting characters, no glob characters, no control characters.
_BAD_REMOTE_NAME = re.compile(r'["\\*?\[\x00-\x1f\x7f]')
# Host and user are positional arguments of sftp and ssh-keyscan.
_BAD_TARGET = re.compile(r"^-|[\s@]")


def _scrub(text: str, cfg) -> str:
    """Trim tool output for messages; never let the password through."""
    text = text or ""
    secret = cfg.sites_sftp_password if cfg.sites_sftp_auth == "password" else ""
    if secret:
        text = text.replace(secret, "***")
    return " ".join(text.split())[:240]


def ensure_dirs(cfg) -> None:
    for d in (_path(cfg), _path(cfg, "incoming"), _path(cfg, "archive")):
        os.makedirs(d, mode=0o750, exist_ok=True)


def _write_atomic(path: str, data: bytes, mode: int = 0o640) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --- Lock and status.json -------------------------------------------------------


class StateLock:
    """Exclusive flock on `<sites_dir>/.lock`.

    Non-blocking by default (interactive commands fail fast with Busy);
    `wait_seconds` polls for the lock (used by the systemd fetch unit).
    """

    def __init__(self, cfg, wait_seconds: int = 0):
        self.cfg = cfg
        self.wait_seconds = wait_seconds
        self.fd = None

    def __enter__(self):
        ensure_dirs(self.cfg)
        self.fd = os.open(_path(self.cfg, LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o640)
        deadline = time.monotonic() + max(0, self.wait_seconds)
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    self.fd = None
                    raise Busy("another catalog operation is running (fetch, import "
                               "or rollback); try again in a few minutes")
                time.sleep(1)

    def __exit__(self, *exc):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def read_status(cfg) -> dict:
    try:
        with open(_path(cfg, STATUS_FILE)) as f:
            data = json.load(f)
        if isinstance(data, dict):
            data.setdefault("current", None)
            data.setdefault("attempts", [])
            return data
    except (OSError, ValueError):
        pass
    return {"schema": 1, "current": None, "attempts": []}


def _write_status(cfg, status: dict) -> None:
    status["attempts"] = status.get("attempts", [])[:MAX_ATTEMPTS]
    _write_atomic(_path(cfg, STATUS_FILE),
                  json.dumps(status, indent=2, ensure_ascii=False).encode("utf-8"))


def _record(cfg, status: dict, at: datetime, method: str, outcome: str, reason: str = "",
            detail: str = "", source_name: str = "", sha256: str = "",
            sites: Optional[int] = None) -> dict:
    attempt = {"at": at.isoformat(), "method": method, "outcome": outcome,
               "reason": reason, "detail": _scrub(detail, cfg),
               "source_name": source_name, "source_sha256": sha256}
    if sites is not None:
        attempt["sites"] = sites
    status.setdefault("attempts", []).insert(0, attempt)
    _write_status(cfg, status)
    return attempt


def _clean_incoming(cfg) -> None:
    d = _path(cfg, "incoming")
    try:
        names = os.listdir(d)
    except OSError:
        return
    for name in names:
        try:
            os.unlink(os.path.join(d, name))
        except OSError:
            pass


# --- SSH / SFTP argv ------------------------------------------------------------------


def build_ssh_options(cfg, host_key_type: Optional[str] = None) -> List[str]:
    """`-o` options shared by every sftp invocation (research R1).

    No `-F /dev/null`: it would drop the RHEL crypto-policy includes.
    """
    opts = [
        f"UserKnownHostsFile={_path(cfg, KNOWN_HOSTS)}",
        "GlobalKnownHostsFile=/dev/null",
        "HashKnownHosts=no",
        "UpdateHostKeys=no",
        f"ConnectTimeout={max(5, min(30, cfg.sites_sftp_timeout))}",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=4",
    ]
    if cfg.sites_host_key_mode == "tofu":
        opts.append("StrictHostKeyChecking=accept-new")
    else:
        opts.append("StrictHostKeyChecking=yes")
        if host_key_type:
            opts.append(f"HostKeyAlgorithms={_HOSTKEY_ALGOS.get(host_key_type, host_key_type)}")
    if cfg.sites_sftp_auth == "password":
        opts += ["PreferredAuthentications=password", "PubkeyAuthentication=no",
                 "NumberOfPasswordPrompts=1"]
    else:
        opts += ["BatchMode=yes", "IdentitiesOnly=yes"]
    argv: List[str] = []
    for o in opts:
        argv += ["-o", o]
    return argv


def build_sftp_argv(cfg, host_key_type: Optional[str] = None) -> List[str]:
    """Full argv; the batch script is read from stdin (`-b -`).

    Password mode: `sftp -b` forces BatchMode=yes, which disables password
    authentication. ssh keeps the first value of an option, so
    `-o BatchMode=no` must come before `-b`.
    """
    target = f"{cfg.sites_sftp_username}@{cfg.sites_sftp_host}"
    if cfg.sites_sftp_auth == "password":
        head = ["sshpass", "-e", "sftp", "-o", "BatchMode=no"]
        auth = []
    else:
        head = ["sftp"]
        auth = ["-i", cfg.sites_sftp_key_file]
    return head + build_ssh_options(cfg, host_key_type) + auth + [
        "-P", str(cfg.sites_sftp_port), "-b", "-", "--", target]


def build_env(cfg) -> dict:
    env = dict(os.environ)
    env.pop("SSHPASS", None)
    env["LC_ALL"] = "C"
    if cfg.sites_sftp_auth == "password":
        env["SSHPASS"] = cfg.sites_sftp_password
    return env


def check_config(cfg) -> None:
    missing = [k for k, v in (("sftp_host", cfg.sites_sftp_host),
                              ("sftp_username", cfg.sites_sftp_username),
                              ("sftp_remote_path", cfg.sites_sftp_remote_path)) if not v]
    if cfg.sites_sftp_auth not in ("key", "password"):
        missing.append("sftp_auth (key or password)")
    elif cfg.sites_sftp_auth == "password" and not cfg.sites_sftp_password:
        missing.append("sftp_password")
    elif cfg.sites_sftp_auth == "key" and not os.path.isfile(cfg.sites_sftp_key_file):
        missing.append(f"sftp_key_file ({cfg.sites_sftp_key_file} not found)")
    if cfg.sites_host_key_mode not in ("pinned", "tofu"):
        missing.append("sftp_host_key_mode (pinned or tofu)")
    elif cfg.sites_host_key_mode == "pinned" and not cfg.sites_host_key_fingerprint:
        missing.append("sftp_host_key_fingerprint")
    for key, value in (("sftp_host", cfg.sites_sftp_host),
                       ("sftp_username", cfg.sites_sftp_username)):
        if value and _BAD_TARGET.search(value):
            missing.append(f"{key} (must not start with '-' or contain spaces or '@')")
    if missing:
        raise FetchError("bad_config", "missing or invalid [sites] " + ", ".join(missing))
    _check_remote_text(cfg.sites_sftp_remote_path, "sftp_remote_path")
    _check_remote_text(cfg.sites_sftp_remote_pattern, "sftp_remote_pattern")
    if "/" in cfg.sites_sftp_remote_pattern:
        raise FetchError("bad_config", "sftp_remote_pattern is a file name pattern, "
                                       "without directories")


# --- Host keys ------------------------------------------------------------------------


def key_fingerprint(key_b64: str) -> str:
    """OpenSSH SHA256 fingerprint of a base64 public key blob."""
    digest = hashlib.sha256(base64.b64decode(key_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _norm_pin(pin: str) -> str:
    pin = pin.strip()
    if not pin.upper().startswith("SHA256:"):
        pin = "SHA256:" + pin
    return "SHA256:" + pin.split(":", 1)[1].rstrip("=")


def _key_lines(text: str) -> List[Tuple[str, str, str]]:
    """(host, type, b64) for each key line of keyscan / known_hosts output."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            out.append((parts[0], parts[1], parts[2]))
    return out


def _host_label(cfg) -> str:
    """Host column as ssh writes it in known_hosts."""
    host, port = cfg.sites_sftp_host, cfg.sites_sftp_port
    return host if port == 22 else f"[{host}]:{port}"


def _matching_key(lines, pin: str, host: Optional[str] = None) -> Optional[Tuple[str, str, str]]:
    for entry in lines:
        if host is not None and host not in entry[0].split(","):
            continue
        try:
            if key_fingerprint(entry[2]) == pin:
                return entry
        except (ValueError, TypeError):
            continue
    return None


def keyscan(cfg) -> List[Tuple[str, str, str]]:
    try:
        res = _run(["ssh-keyscan", "-T", "10", "-t", "ed25519,ecdsa,rsa",
                    "-p", str(cfg.sites_sftp_port), "--", cfg.sites_sftp_host],
                   capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise FetchError("missing_tool", "ssh-keyscan not installed (openssh-clients)")
    except subprocess.TimeoutExpired:
        raise FetchError("timeout", "ssh-keyscan did not answer", transient=True)
    lines = _key_lines(res.stdout)
    if not lines:
        raise FetchError("connect_failed", f"no host key received from "
                         f"{cfg.sites_sftp_host}:{cfg.sites_sftp_port}", transient=True)
    return lines


def ensure_known_hosts(cfg) -> Optional[str]:
    """Pinned mode: make sure known_hosts holds the pinned key; return its type.

    The file is rebuilt from ssh-keyscan keeping only the key whose
    fingerprint equals the pin, so a man in the middle during the scan can
    only offer keys that are then discarded (fail closed). Tofu mode
    leaves the file to ssh (accept-new) and returns None.
    """
    if cfg.sites_host_key_mode == "tofu":
        return None
    pin = _norm_pin(cfg.sites_host_key_fingerprint)
    kh = _path(cfg, KNOWN_HOSTS)
    try:
        with open(kh) as f:
            found = _matching_key(_key_lines(f.read()), pin, _host_label(cfg))
        if found:
            return found[1]
    except OSError:
        pass
    offered = keyscan(cfg)
    found = _matching_key(offered, pin)
    if not found:
        fps = []
        for _, t, b in offered:
            try:
                fps.append(f"{t} {key_fingerprint(b)}")
            except ValueError:  # binascii.Error: malformed key blob
                fps.append(f"{t} (unreadable key)")
        fps = ", ".join(sorted(set(fps)))
        raise FetchError("host_key_mismatch",
                         f"no host key matches the pinned fingerprint (server offers: {fps})")
    _write_atomic(kh, (" ".join(found) + "\n").encode("ascii"), mode=0o600)
    return found[1]


# --- Remote operations -----------------------------------------------------------------


# "Connection closed" alone is also what a server prints when it drops a
# disabled account, so it is transient only during the key exchange.
_TRANSIENT_HINTS = ("connection refused", "connection timed out", "timed out",
                    "could not resolve", "no route to host", "network is unreachable",
                    "connection reset", "broken pipe", "kex_exchange_identification")


def _classify(code: int, stderr: str, cfg) -> FetchError:
    low = (stderr or "").lower()
    detail = _scrub(stderr, cfg)
    if "remote host identification has changed" in low:
        return FetchError("host_key_changed", "the SFTP server presents a different host key")
    if "host key verification failed" in low or (cfg.sites_sftp_auth == "password" and code == 6):
        return FetchError("host_key_mismatch", detail)
    # ssh's own rejection reads "Permission denied (publickey,password)." or
    # "Permission denied, please try again."; a bare "Permission denied" after
    # login comes from the server's file permissions.
    if ("permission denied (" in low or "permission denied, please" in low
            or (cfg.sites_sftp_auth == "password" and code == 5)):
        return FetchError("auth_failed", "authentication rejected by the SFTP server")
    if "permission denied" in low:
        return FetchError("remote_permission", detail)
    if any(h in low for h in _TRANSIENT_HINTS):
        return FetchError("connect_failed", detail, transient=True)
    if "connection closed" in low:
        return FetchError("connect_failed", detail + " (closed by the server: account or "
                          "access rule?)")
    if "no such file" in low or "not found" in low:
        return FetchError("remote_not_found", detail)
    return FetchError("transfer_failed", detail or f"sftp exit code {code}", transient=True)


def _sftp(cfg, script: str, host_key_type: Optional[str]) -> str:
    argv = build_sftp_argv(cfg, host_key_type)
    try:
        res = _run(argv, input=script, capture_output=True, text=True,
                   env=build_env(cfg), timeout=cfg.sites_sftp_timeout * 2)
    except FileNotFoundError:
        tool = "sshpass" if argv[0] == "sshpass" else "sftp (openssh-clients)"
        raise FetchError("missing_tool", f"{tool} not installed")
    except subprocess.TimeoutExpired:
        raise FetchError("timeout", f"no answer within {cfg.sites_sftp_timeout * 2} s",
                         transient=True)
    if res.returncode != 0:
        raise _classify(res.returncode, res.stderr, cfg)
    return res.stdout or ""


def parse_ls_long(stdout: str) -> List[Tuple[str, int]]:
    """(path, size) from sftp `ls -l` output, in listing order."""
    entries = []
    for line in stdout.splitlines():
        if line.startswith("sftp>"):
            continue
        parts = line.split(None, 8)
        if len(parts) == 9 and parts[0][:1] in "-l" and parts[4].isdigit():
            entries.append((parts[8], int(parts[4])))
    return entries


def remote_stat(cfg, host_key_type: Optional[str] = None) -> Tuple[str, int]:
    """Locate the remote file: exact path, or newest file matching the pattern."""
    base = cfg.sites_sftp_remote_path
    pattern = cfg.sites_sftp_remote_pattern
    if pattern:
        target = base.rstrip("/") + "/" + pattern
        script = f'-ls -lnt "{target}"\n'
    else:
        target = base
        script = f'-ls -ln "{target}"\n'
    entries = parse_ls_long(_sftp(cfg, script, host_key_type))
    if not entries:
        raise FetchError("remote_not_found", f"nothing at {target}")
    path, size = entries[0]
    if _BAD_REMOTE_NAME.search(path):
        raise FetchError("remote_bad_name", f"refusing remote file name {path!r}")
    if pattern and "/" not in path:
        path = base.rstrip("/") + "/" + path
    if size > cfg.sites_max_file_bytes:
        raise FetchError("too_large", f"{size} bytes > max_file_mb")
    return path, size


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _sftp_get_capped(cfg, script: str, dest: str, host_key_type: Optional[str]) -> None:
    """Run the `get` batch, killing sftp as soon as `dest` exceeds max_file_mb.

    The size from `ls` is the server's word; a hostile server could announce
    a small file and stream without end, so the cap is enforced while the
    file grows instead of after the transfer.
    """
    argv = build_sftp_argv(cfg, host_key_type)
    limit = cfg.sites_max_file_bytes
    timeout = cfg.sites_sftp_timeout * 2
    try:
        proc = _spawn(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True, env=build_env(cfg))
    except FileNotFoundError:
        tool = "sshpass" if argv[0] == "sshpass" else "sftp (openssh-clients)"
        raise FetchError("missing_tool", f"{tool} not installed")
    deadline = time.monotonic() + timeout
    pending = script
    while True:
        try:
            _out, err = proc.communicate(pending, timeout=_POLL_SECONDS)
            break
        except subprocess.TimeoutExpired:
            pending = None  # already handed to the child
            if _size(dest) > limit:
                proc.kill()
                proc.communicate()
                raise FetchError("too_large", f"download passed {limit} bytes (max_file_mb)")
            if time.monotonic() > deadline:
                proc.kill()
                proc.communicate()
                raise FetchError("timeout", f"no answer within {timeout} s", transient=True)
    if proc.returncode != 0:
        raise _classify(proc.returncode, err, cfg)


def download(cfg, remote: str, dest: str, host_key_type: Optional[str] = None) -> None:
    _check_remote_text(remote, "remote file name")
    _check_remote_text(dest, "local staging path")
    _sftp_get_capped(cfg, f'get "{remote}" "{dest}"\n', dest, host_key_type)
    if not os.path.isfile(dest):
        raise FetchError("transfer_failed", "download produced no file", transient=True)
    if os.path.getsize(dest) > cfg.sites_max_file_bytes:
        raise FetchError("too_large", f"{os.path.getsize(dest)} bytes > max_file_mb")


def check_connection(cfg) -> dict:
    """Connect, authenticate and stat the remote file. No state change."""
    check_config(cfg)
    try:
        ensure_dirs(cfg)
        key_type = ensure_known_hosts(cfg)
    except OSError as exc:
        raise FetchError("io_error", exc.strerror or str(exc))
    path, size = remote_stat(cfg, key_type)
    return {"remote": path, "size": size, "host_key_type": key_type or ""}


# --- Acceptance --------------------------------------------------------------------------


def _current_sites(cfg) -> Optional[int]:
    catalog, _ = sc.load_current(cfg)
    return catalog.counts["sites"] if catalog else None


def _archive_name(at: datetime, sha: str) -> str:
    return f"{at.strftime('%Y%m%dT%H%M%S')}_{sha[:8]}.csv"


def _archive(cfg, data: bytes, sha: str, at: datetime) -> None:
    """Keep one archive file per content; its timestamp is the last acceptance."""
    adir = _path(cfg, "archive")
    name = _archive_name(at, sha)
    for old in os.listdir(adir):
        m = ARCHIVE_RE.match(old)
        if m and m.group(2) == sha[:8] and _sha256_file(os.path.join(adir, old)) == sha:
            os.replace(os.path.join(adir, old), os.path.join(adir, name))
            return
    _write_atomic(os.path.join(adir, name), data)


def _summary(catalog: "sc.SiteCatalog", source_name: str, accepted_at: str,
             checked_at: str) -> dict:
    return {"source_name": source_name, "source_sha256": catalog.source_sha256,
            "accepted_at": accepted_at, "checked_at": checked_at,
            "counts": dict(catalog.counts)}


def accept_file(path: str, method: str, cfg, source_name: str = "",
                now: Optional[datetime] = None) -> dict:
    """Validate `path` and make it current when it passes. Caller holds StateLock.

    Returns the recorded attempt. `current.csv` is only ever replaced by
    `os.replace` after parsing and validation succeeded.
    """
    now = now or _now(cfg)
    source_name = source_name or os.path.basename(path)
    status = read_status(cfg)
    sha = ""
    try:
        try:
            sc.check_size(os.path.getsize(path), cfg)
            with open(path, "rb") as f:
                data = f.read()
            catalog = sc.parse_catalog(data, cfg)
            sha = catalog.source_sha256
            cur = sc.current_path(cfg)
            if os.path.exists(cur) and _sha256_file(cur) == sha:
                # Same bytes, but settings may have changed since acceptance.
                sc.validate_catalog(catalog, cfg)
                prev = status.get("current") or {}
                status["current"] = _summary(catalog, prev.get("source_name") or source_name,
                                             prev.get("accepted_at") or now.isoformat(),
                                             now.isoformat())
                return _record(cfg, status, now, method, "unchanged", source_name=source_name,
                               sha256=sha, sites=catalog.counts["sites"])
            sc.validate_catalog(catalog, cfg, previous_sites=_current_sites(cfg))
        except sc.CatalogRejected as exc:
            return _record(cfg, status, now, method, "rejected", exc.reason, exc.detail,
                           source_name, sha)
        # Archive first: if it fails, current.csv and status.json still agree.
        _archive(cfg, data, sha, now)
        _write_atomic(sc.current_path(cfg), data)
        status["current"] = _summary(catalog, source_name, now.isoformat(), now.isoformat())
        attempt = _record(cfg, status, now, method, "accepted", source_name=source_name,
                          sha256=sha, sites=catalog.counts["sites"])
        try:
            cleanup_archive(cfg, now)
        except OSError as exc:
            log.warning("event=sites_archive_cleanup error=%s", exc)
        return attempt
    except OSError as exc:
        return _record(cfg, status, now, method, "failed", "io_error",
                       exc.strerror or str(exc), source_name, sha)
    finally:
        _clean_incoming(cfg)


def log_attempt(attempt: dict, method: str, dry_run: bool = False, extra: str = "") -> None:
    level = log.info if attempt["outcome"] in ("accepted", "unchanged", "valid") else log.error
    level("event=sites_%s outcome=%s reason=%s source=%s sha8=%s sites=%s dry_run=%s%s",
          method, attempt["outcome"], attempt.get("reason") or "-",
          attempt.get("source_name") or "-", (attempt.get("source_sha256") or "")[:8] or "-",
          attempt.get("sites", "-"), str(dry_run).lower(), extra)


def validate_file(path: str, cfg, compare_current: bool = True) -> dict:
    """Parse and validate without touching state. Never raises CatalogRejected."""
    result = {"ok": False, "reason": "", "detail": "", "catalog": None}
    try:
        sc.check_size(os.path.getsize(path), cfg)
        with open(path, "rb") as f:
            catalog = sc.parse_catalog(f.read(), cfg)
        result["catalog"] = catalog
        prev = _current_sites(cfg) if compare_current else None
        if prev and _sha256_file(sc.current_path(cfg)) == catalog.source_sha256:
            prev = None
        sc.validate_catalog(catalog, cfg, previous_sites=prev)
        result["ok"] = True
    except sc.CatalogRejected as exc:
        result.update(reason=exc.reason, detail=exc.detail)
    except OSError as exc:
        result.update(reason="io_error", detail=exc.strerror or str(exc))
    return result


def fetch(cfg, dry_run: bool = False, retry: bool = True) -> dict:
    """Download, validate and (unless dry_run) accept. Caller holds StateLock.

    Transport errors are retried `fetch_retries` times, `fetch_retry_delay`
    seconds apart; configuration, host key, authentication and validation
    errors are final.
    """
    started = time.monotonic()
    tries = 1 + (cfg.sites_fetch_retries if retry else 0)
    dest = _path(cfg, "incoming", f"download-{os.getpid()}.csv")
    remote = ""
    err: Optional[FetchError] = None
    ensure_dirs(cfg)
    try:
        check_config(cfg)
    except FetchError as exc:
        err = exc
        tries = 0
    for n in range(1, tries + 1):
        try:
            try:
                key_type = ensure_known_hosts(cfg)
                remote, _size = remote_stat(cfg, key_type)
                download(cfg, remote, dest, key_type)
            except OSError as exc:  # local state dir unwritable or full
                raise FetchError("io_error", exc.strerror or str(exc))
            err = None
            break
        except FetchError as exc:
            err = exc
            if not exc.transient or n == tries:
                break
            log.warning("event=sites_fetch_retry attempt=%d/%d reason=%s delay=%ds",
                        n, tries, exc.reason, cfg.sites_fetch_retry_delay)
            _sleep(cfg.sites_fetch_retry_delay)
    name = os.path.basename(remote) if remote else ""
    if err is not None:
        _clean_incoming(cfg)
        # An oversized file is the source's fault, like a validation failure.
        outcome = "rejected" if err.reason == "too_large" else "failed"
        attempt = {"outcome": outcome, "reason": err.reason, "detail": _scrub(err.detail, cfg),
                   "source_name": name, "source_sha256": ""}
        if not dry_run:
            attempt = _record(cfg, read_status(cfg), _now(cfg), "sftp", outcome, err.reason,
                              err.detail, name)
    elif dry_run:
        res = validate_file(dest, cfg)
        cat = res["catalog"]
        _clean_incoming(cfg)
        attempt = {"outcome": "valid" if res["ok"] else "rejected", "reason": res["reason"],
                   "detail": res["detail"], "source_name": name,
                   "source_sha256": cat.source_sha256 if cat else "",
                   "sites": cat.counts["sites"] if cat else None}
    else:
        attempt = accept_file(dest, "sftp", cfg, source_name=name)
    log_attempt(dict(attempt, source_name=name), "fetch", dry_run,
                 " duration=%.1fs" % (time.monotonic() - started))
    return attempt


# --- History ------------------------------------------------------------------------------


def history(cfg) -> List[dict]:
    """Archived versions, newest first."""
    adir = _path(cfg, "archive")
    try:
        names = os.listdir(adir)
    except OSError:
        return []
    try:
        cur_sha8 = _sha256_file(sc.current_path(cfg))[:8]
    except OSError:
        cur_sha8 = ""
    out = []
    for name in names:
        m = ARCHIVE_RE.match(name)
        if not m:
            continue
        try:
            at = datetime.strptime(m.group(1), "%Y%m%dT%H%M%S")
            size = os.path.getsize(os.path.join(adir, name))
        except (ValueError, OSError):  # bad timestamp, or removed meanwhile
            continue
        out.append({"version": name, "at": at, "sha8": m.group(2), "size": size,
                    "current": m.group(2) == cur_sha8})
    out.sort(key=lambda v: v["version"], reverse=True)
    return out


def find_version(cfg, version: str) -> Optional[str]:
    """Archive path by file name, timestamp or sha8 prefix (unique match only)."""
    version = version.strip()
    hits = [v for v in history(cfg)
            if version and (v["version"] == version or v["version"].startswith(version)
                            or v["sha8"].startswith(version))]
    if len(hits) != 1:
        return None
    return _path(cfg, "archive", hits[0]["version"])


def rollback(cfg, version: str) -> dict:
    """Re-validate an archived version and make it current. Caller holds StateLock."""
    path = find_version(cfg, version)
    if not path:
        raise FetchError("version_not_found", f"no single archived version matches {version!r}")
    return accept_file(path, "rollback", cfg, source_name=f"archive/{os.path.basename(path)}")


def cleanup_archive(cfg, now: Optional[datetime] = None) -> List[str]:
    """Delete archives older than archive_retention_days.

    Always kept: the newest archive older than the cutoff (it was current
    at the start of the retention window) and the one equal to current.csv.
    """
    now = (now or _now(cfg)).replace(tzinfo=None)
    cutoff = now - timedelta(days=cfg.sites_archive_retention_days)
    old = [v for v in history(cfg) if v["at"] < cutoff]
    removed = []
    for v in old[1:]:
        if v["current"]:
            continue
        try:
            os.unlink(_path(cfg, "archive", v["version"]))
            removed.append(v["version"])
        except OSError:
            pass
    if removed:
        log.info("event=sites_archive_cleanup removed=%d", len(removed))
    return removed


# --- Status helpers -------------------------------------------------------------------------


def staleness(cfg, status: Optional[dict] = None, now: Optional[datetime] = None) -> dict:
    """{'state': ok|stale|missing, 'age_days': float|None, 'last_attempt': dict|None}."""
    status = status if status is not None else read_status(cfg)
    now = now or _now(cfg)
    last = (status.get("attempts") or [None])[0]
    if not os.path.exists(sc.current_path(cfg)):
        return {"state": "missing", "age_days": None, "last_attempt": last}
    checked = (status.get("current") or {}).get("checked_at")
    age = None
    if checked:
        try:
            dt = datetime.fromisoformat(checked)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=now.tzinfo)
            age = (now - dt).total_seconds() / 86400.0
        except ValueError:
            age = None
    if age is None:
        mtime = datetime.fromtimestamp(os.path.getmtime(sc.current_path(cfg)), now.tzinfo)
        age = (now - mtime).total_seconds() / 86400.0
    state = "stale" if age > cfg.sites_max_age_days else "ok"
    return {"state": state, "age_days": age, "last_attempt": last}
