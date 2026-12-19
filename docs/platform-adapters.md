# Platform adapters

**Code:** `seccon/platforms/`

Checks never branch on the operating system or Linux distribution. Everything that differs between systems sits behind one interface, the `Platform` class, and each check asks `ctx.platform` for facts. The check decides what the facts mean (severity, wording); the adapter only knows how to get them on its system.

```
seccon/platforms/
  __init__.py        select() / current(): picks the adapter once
  base.py            Platform interface with safe "unknown" defaults; Issue, Updates, Firewall, AntivirusReport
  linux/
    base.py          LinuxPlatform: shared by every distro, and the fallback for unknown ones
    debian.py        Debian, Ubuntu, Mint, Pop!_OS, ...  (apt, dpkg, unattended-upgrades)
    fedora.py        Fedora, RHEL, Rocky, AlmaLinux, ... (dnf, rpm, dnf-automatic)
    opensuse.py      openSUSE, SLE                      (zypper, rpm)
    arch.py          Arch, Manjaro, EndeavourOS, ...    (pacman)
  windows/base.py    WindowsPlatform: registry, PowerShell, Defender, Authenticode
  macos/base.py      MacOSPlatform: browser locations only so far
```

## How the adapter is chosen
`current()` runs once per process (`lru_cache`) and is the default for `Context.platform`.

1. `util.PLATFORM` gives the family: `windows`, `macos` or `linux`.
2. On Linux, `/etc/os-release` is read with `platform.freedesktop_os_release()`.
3. `select()` tries the `ID` first, then each word of `ID_LIKE`, against every adapter's `ids` set. The first match wins.
4. No match → plain `LinuxPlatform`.

The machine-readable `ID`/`ID_LIKE` fields are used, not the display name, because derivatives declare their parent there:

| Distribution | `ID` | `ID_LIKE` | Adapter |
|---|---|---|---|
| Ubuntu | `ubuntu` | `debian` | Debian |
| Linux Mint | `linuxmint` | `ubuntu debian` | Debian |
| Rocky Linux | `rocky` | `rhel centos fedora` | Fedora |
| Manjaro | `manjaro` | `arch` | Arch |
| NixOS | `nixos` | — | generic Linux |

The display name (`PRETTY_NAME`, e.g. "Fedora Linux 41") is only used in page text, through `Platform.name`.

## What lives where
| Concern | Interface method | Linux base | Distro modules | Windows |
|---|---|---|---|---|
| Install / upgrade advice | `install_command`, `install_hint`, `upgrade_hint` | — | prefix, renamed and unpackaged packages | Windows Update |
| Pending updates | `pending_updates()` → `Updates` | — | apt / dnf / zypper / pacman, cache-only | days since last hotfix |
| Automatic updates | `auto_updates()` | — | unattended-upgrades, dnf-automatic | — |
| Restart needed | `reboot_needed()` | running kernel's modules removed | Debian flag file, `needs-restarting`, `zypper needs-rebooting` | — |
| Firewall | `firewall()` → `Firewall` | ufw, firewalld, nftables, iptables | — | firewall profiles |
| Disk encryption | `disk_encrypted()` | LUKS via `lsblk` | — | BitLocker |
| OS-only settings | `os_specific_hardening()` → `[Issue]` | SSH server, GNOME screen lock, Secure Boot, home permissions | `ssh_unit` name | UAC, Remote Desktop |
| Autostart entries | `autostart_entries()` | XDG, systemd, cron, shell files, `/etc` | package ownership (`unowned()`: dpkg, rpm, pacman) | Run keys, Winlogon, Startup folder, scheduled tasks |
| Antivirus | `antivirus_scan()` → `AntivirusReport` | ClamAV | ClamAV package names | Defender |
| Processes | `process_exe`, `classify_exe`, `is_fake_kernel_thread`, `review_unsigned` | `/proc` exe, temp-folder rules | — | AppData rules, Authenticode |
| Browsers | `chromium_roots`, `firefox_roots`, `forced_extension_policies` | `~/.config`, snap, flatpak; policy JSON files | — | `%LOCALAPPDATA%`; policy registry keys |
| Credential files | `app_credential_paths` | `~/.local/share`, `~/.config` | — | `%APPDATA%` |

## Rules
- **Defaults mean "unknown", never "fine" or "bad".** `pending_updates()` returning `None` becomes an info finding ("Couldn't check"), `firewall().on is None` becomes "No firewall detected" at low/info, or info "Couldn't read the … status" when the adapter names a known firewall (`tool`) it couldn't query. An adapter can pin the "off" severity with `Firewall.off_severity` (Windows: high). An unsupported system never gets a false alarm and never crashes.
- **No network.** Update queries use only local caches (`apt list`, `dnf -C`, `zypper --no-refresh`, `pacman -Qu`). The only outbound traffic is still the breach lookup.
- **Adapters observe, they don't fix.** Same read-only rule as the checks.
- **Pure parsers.** Every parser of command output is a module-level function (`parse_apt_upgradable`, `parse_dnf_security`, ...) tested with sample text in `tests/test_platforms.py`.
- **Windows-only imports** (`winreg`) stay inside methods, so every adapter imports on every OS.

## Adding a distribution family
1. Create `seccon/platforms/linux/<family>.py` with a `LinuxPlatform` subclass.
2. Set `ids` (os-release IDs), `install_prefix`, `upgrade_command`, and override what differs: `pending_updates`, `auto_updates`, `reboot_needed`, `unowned`, `package_renames`, `not_packaged`, `ssh_unit`.
3. Add the class to `DISTROS` in `seccon/platforms/linux/__init__.py`.
4. Add an os-release case to `test_select_linux_adapter` and tests for each new parser.

No check or template changes are needed.

## Testing a check without the real system
Because checks only use `ctx.platform`, a test can pass a fake adapter. `tests/test_platforms.py` drives `hardening` and `persistence` with a `FakePlatform` and with the bare `Platform` base class (everything unknown).

## Status
- `DebianPlatform` and `LinuxPlatform`: tested on Ubuntu 24.04.
- Fedora, openSUSE and Arch adapters: parsers tested with sample output, not run on a real system.
- `WindowsPlatform`: moved unchanged from the old checks; not yet run on real Windows.
