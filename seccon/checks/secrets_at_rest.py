"""Credential files that infostealers collect besides browsers:
plaintext tokens, app sessions (Telegram/Discord/Steam), crypto wallets,
SSH keys without a passphrase."""
from __future__ import annotations

from pathlib import Path

from ..models import CheckResult
from ..util import HOME, run, which
from . import register


ROTATE = ("If this computer was ever infected, revoke/regenerate this token on the service's website (do it from the phone) "
          "and log in again.")
WALLET = "Crypto wallets are prime targets; use a hardware wallet or keep wallet apps on the phone."

# Dotfiles in the home folder: the same relative path on every OS.
HOME_TARGETS = [
    ("Git credentials in plain text", HOME / ".git-credentials", "high",
     "This file stores tokens unencrypted. Revoke the tokens on GitHub/GitLab (from the phone), delete the file and use `gh auth login` or SSH keys with a passphrase."),
    (".netrc passwords in plain text", HOME / ".netrc", "high", "Plaintext passwords. Remove what you don't need and rotate those credentials."),
    ("AWS credentials", HOME / ".aws" / "credentials", "medium", ROTATE),
    ("Docker registry login", HOME / ".docker" / "config.json", "low", ROTATE),
    ("npm token", HOME / ".npmrc", "low", ROTATE),
    ("PyPI token", HOME / ".pypirc", "low", ROTATE),
    ("Google Cloud credentials", HOME / ".config" / "gcloud" / "credentials.db", "low", ROTATE),
    ("GitHub CLI token", HOME / ".config" / "gh" / "hosts.yml", "low", ROTATE),
    ("Kubernetes config", HOME / ".kube" / "config", "low", ROTATE),
    ("Ethereum keystore", HOME / ".ethereum" / "keystore", "high", WALLET),
    ("Bitcoin wallet", HOME / ".bitcoin" / "wallet.dat", "high", WALLET),
]

# App data whose location differs per OS: the platform adapter supplies the paths
# (Platform.app_credential_paths), this table the severity and advice.
APP_TARGETS = {
    "FileZilla saved servers (plaintext passwords)": ("high", "FileZilla stores passwords readably. Move them to your password manager and clear them in FileZilla."),
    "Electrum wallet": ("high", WALLET),
    "Exodus wallet": ("high", WALLET),
    "Telegram Desktop session": ("low", "Stealers copy this folder to take over Telegram. On the phone: Telegram → Settings → Devices → "
                                        "Terminate all other sessions, and set a 2-step verification password."),
    "Discord desktop session": ("low", "Stealers take the Discord token from here. On the phone: change the Discord password (kills tokens) "
                                       "and log out all devices."),
    "Steam session": ("low", "On the phone: Steam Guard → Deauthorize all other devices."),
}


def _targets(platform) -> list[tuple[str, Path, str, str]]:
    """(label, path, severity-if-present, advice)"""
    app = [(label, path, *APP_TARGETS[label]) for label, path in platform.app_credential_paths()]
    return HOME_TARGETS + app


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
