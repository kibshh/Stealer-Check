"""Credential files that infostealers collect besides browsers:
plaintext tokens, app sessions (Telegram/Discord/Steam), crypto wallets,
SSH keys without a passphrase."""
from __future__ import annotations

from pathlib import Path

from .. import datafiles
from ..models import CheckResult
from ..util import HOME, run, which
from . import register


def _targets(platform) -> list[tuple[str, Path, str, str]]:
    """(label, path, severity-if-present, advice) for this OS, from knowledge/configs/credentials/files.toml."""
    shared = datafiles.load("credentials/shared_advice")
    out = []
    for f in datafiles.load("credentials/files")["file"]:
        advice = f.get("advice") or shared[f["advice_from"]]
        out += [(f["label"], path, f["severity"], advice) for path in platform.os_paths(f)]
    return out


def _ssh_keys(res: CheckResult, platform) -> list[dict]:
    out = []
    ssh = HOME / ".ssh"
    if not ssh.is_dir():
        return out
    keygen = which("ssh-keygen")
    for f in sorted(ssh.iterdir()):
        if not f.is_file() or f.suffix == ".pub" or f.name in ("known_hosts", "known_hosts.old", "config", "authorized_keys"):
            continue
        try:
            head = f.read_text(errors="replace")[:80]
        except OSError:
            continue
        if "PRIVATE KEY" not in head:
            continue
        protected = None
        if "ENCRYPTED" in head:
            protected = True
        elif keygen:
            # succeeds only if the key has NO passphrase; prints the public key, which we discard
            rc, _, _ = run([keygen, "-y", "-P", "", "-f", str(f)], timeout=10)
            protected = rc != 0
        out.append({"file": str(f), "passphrase": protected})
        if protected is False:
            res.add("medium", f"SSH key without a passphrase: {f.name}",
                    "Infostealers copy ~/.ssh. Without a passphrase the key works immediately for the attacker.",
                    f"Add a passphrase: ssh-keygen -p -f {f}  (store the passphrase in your password manager). "
                    "If this PC may have been infected, also replace the key on GitHub/servers.")
    if platform.has_unix_permissions:
        mode = ssh.stat().st_mode & 0o777
        if mode & 0o077:
            res.add("low", "~/.ssh folder is readable by other users", f"Permissions: {oct(mode)}", "Run: chmod 700 ~/.ssh")
    return out


@register("secrets_at_rest", "Credential files on disk", "device",
          "Finds tokens, app sessions, wallets and SSH keys that infostealers grab besides browser data. Only checks that files exist — never reads secrets.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    present = []
    seen = set()
    for label, path, sev, advice in _targets(ctx.platform):
        if path.exists() and str(path) not in seen:
            seen.add(str(path))
            present.append({"label": label, "path": str(path), "severity": sev})
            res.add(sev, f"{label} found", str(path), advice)
    res.data["files"] = present
    res.data["ssh_keys"] = _ssh_keys(res, ctx.platform)
    if not present and not res.data["ssh_keys"]:
        res.add("info", "No common credential files found", "")
    return res
