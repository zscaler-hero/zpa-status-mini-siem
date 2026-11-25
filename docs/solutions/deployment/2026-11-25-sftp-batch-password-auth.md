---
date: "2026-11-25"
problem_type: integration
component: site_fetch.py
symptoms:
  - "sftp -b with sshpass fails with 'Permission denied' although the password is correct"
  - "sshpass hangs or exits 5/6 instead of authenticating in batch mode"
root_cause: tooling-limitation
resolution_type: fix
severity: high
tags:
  - sftp
  - sshpass
  - batch-mode
  - host-key
  - credentials
custom_fields: {}
---

# Password authentication for `sftp -b` (batch) with sshpass

## Problem
The site catalog is fetched with the system `sftp` binary driven by a batch
script on stdin (`sftp -b -`). Some customer servers only accept a password.
Wrapping the command in `sshpass -e` looked enough, but authentication
always failed.

## Root Cause
`sftp -b` forces `BatchMode=yes`, and BatchMode disables every interactive
authentication method, including the password prompt sshpass answers.
ssh keeps the **first** value it sees for an option, so `-o BatchMode=no`
only wins when it comes **before** `-b` on the command line.

## Solution
```python
head = ["sshpass", "-e", "sftp", "-o", "BatchMode=no"]       # before -b
argv = head + ssh_options + ["-P", port, "-b", "-", "--", f"{user}@{host}"]
env["SSHPASS"] = password                                      # never in argv
```
Password mode also sets `PreferredAuthentications=password`,
`PubkeyAuthentication=no` and `NumberOfPasswordPrompts=1` so a wrong
password fails once instead of looping. sshpass exit codes map to reasons:
5 = wrong password (`auth_failed`), 6 = host key unknown (`host_key_mismatch`).

Related hardening on the same call:
- Host key pinning without ssh-keygen: the SHA256 fingerprint is
  `base64(sha256(base64decode(key_blob)))` without padding, computed in
  Python over the `ssh-keyscan` output; only the matching key is written to
  a dedicated `known_hosts` (fail closed if the scan was intercepted).
- `--` before the target and before the `ssh-keyscan` host; host and user
  validated (no leading `-`, no whitespace, no `@`) against option injection.
- Remote file names returned by `ls` are refused when they contain quotes,
  backslashes, glob or control characters, since they are quoted into a
  `get` command.
- "Permission denied (" / "Permission denied, please try again" is ssh
  authentication; a bare "Permission denied" after login is a server file
  permission (`remote_permission`), not a credential problem.

## Prevention
- Any new `sftp -b` / `scp -B` call in password mode: put
  `-o BatchMode=no` first and pass the secret through `SSHPASS` (see also
  `security/2026-04-01-smb-credential-exposure.md`).
- Keep a unit test asserting the argv order (`tests/test_site_fetch.py::test_argv_password_mode`).
- Mask secrets **before** normalizing or truncating a message, otherwise a
  password with spaces or one cut by the truncation escapes the mask.
