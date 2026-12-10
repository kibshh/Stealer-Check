"""Credential files that infostealers collect besides browsers:
plaintext tokens, app sessions (Telegram/Discord/Steam), crypto wallets,
SSH keys without a passphrase."""
from __future__ import annotations

from pathlib import Path

from ..models import CheckResult
from ..util import HOME, PLATFORM, env_path, run, which
from . import register


def _targets() -> list[tuple[str, Path, str, str]]:
    """(label, path, severity-if-present, advice)"""
    rotate = "If this computer was ever infected, revoke/regenerate this token on the service's website (do it from the phone) and log in again."
    t = [
        ("Git credentials in plain text", HOME / ".git-credentials", "high",
         "This file stores tokens unencrypted. Revoke the tokens on GitHub/GitLab (from the phone), delete the file and use `gh auth login` or SSH keys with a passphrase."),
        (".netrc passwords in plain text", HOME / ".netrc", "high", "Plaintext passwords. Remove what you don't need and rotate those credentials."),
        ("AWS credentials", HOME / ".aws" / "credentials", "medium", rotate),
        ("Docker registry login", HOME / ".docker" / "config.json", "low", rotate),
        ("npm token", HOME / ".npmrc", "low", rotate),
        ("PyPI token", HOME / ".pypirc", "low", rotate),
        ("Google Cloud credentials", HOME / ".config" / "gcloud" / "credentials.db", "low", rotate),
        ("GitHub CLI token", HOME / ".config" / "gh" / "hosts.yml", "low", rotate),
        ("Kubernetes config", HOME / ".kube" / "config", "low", rotate),
        ("FileZilla saved servers (plaintext passwords)", HOME / ".config" / "filezilla" / "sitemanager.xml", "high",
         "FileZilla stores passwords readably. Move them to your password manager and clear them in FileZilla."),
        ("Electrum wallet", HOME / ".electrum" / "wallets", "high", "Crypto wallets are prime targets; use a hardware wallet or keep wallet apps on the phone."),
        ("Ethereum keystore", HOME / ".ethereum" / "keystore", "high", "Crypto wallets are prime targets."),
        ("Bitcoin wallet", HOME / ".bitcoin" / "wallet.dat", "high", "Crypto wallets are prime targets."),
        ("Exodus wallet", HOME / ".config" / "Exodus", "high", "Crypto wallets are prime targets."),
        ("Telegram Desktop session", HOME / ".local" / "share" / "TelegramDesktop" / "tdata", "low",
         "Stealers copy this folder to take over Telegram. On the phone: Telegram → Settings → Devices → Terminate all other sessions, and set a 2-step verification password."),
        ("Discord desktop session", HOME / ".config" / "discord" / "Local Storage", "low",
         "Stealers take the Discord token from here. On the phone: change the Discord password (kills tokens) and log out all devices."),
        ("Steam session", HOME / ".steam" / "steam" / "config" / "loginusers.vdf", "low", "On the phone: Steam Guard → Deauthorize all other devices."),
    ]
    if PLATFORM == "windows":
        roaming = env_path("APPDATA") or HOME / "AppData" / "Roaming"
        t += [
            ("Telegram Desktop session", roaming / "Telegram Desktop" / "tdata", "low",
             "Stealers copy this folder to take over Telegram. On the phone: Telegram → Settings → Devices → Terminate all other sessions."),
            ("Discord desktop session", roaming / "discord" / "Local Storage", "low",
             "On the phone: change the Discord password and log out all devices."),
            ("FileZilla saved servers (plaintext passwords)", roaming / "FileZilla" / "sitemanager.xml", "high", "Move them to your password manager."),
            ("Exodus wallet", roaming / "Exodus", "high", "Crypto wallets are prime targets."),
            ("Electrum wallet", roaming / "Electrum" / "wallets", "high", "Crypto wallets are prime targets."),
            ("Steam session", Path("C:/Program Files (x86)/Steam/config/loginusers.vdf"), "low", "On the phone: Steam Guard → Deauthorize all other devices."),
        ]
    return t


def _ssh_keys(res: CheckResult) -> list[dict]:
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
    if PLATFORM != "windows":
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
    for label, path, sev, advice in _targets():
        if path.exists() and str(path) not in seen:
            seen.add(str(path))
            present.append({"label": label, "path": str(path), "severity": sev})
            res.add(sev, f"{label} found", str(path), advice)
    res.data["files"] = present
    res.data["ssh_keys"] = _ssh_keys(res)
    if not present and not res.data["ssh_keys"]:
        res.add("info", "No common credential files found", "")
    return res
