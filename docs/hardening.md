# System hardening check

**Code:** `seccon/checks/hardening.py` (turns facts into findings), facts from the platform adapter: `seccon/platforms/linux/*.py`, `seccon/platforms/windows/base.py` ([platform-adapters.md](platform-adapters.md)). Everything here works without root.

## Linux
The check must work on any distribution. The distro adapter (Debian, Fedora, openSUSE, Arch, or generic Linux) answers `pending_updates()`, `auto_updates()`, `reboot_needed()`; the shared `LinuxPlatform` answers firewall, disk encryption and the OS-only items. Every update query is **cache-only**: the console makes no network requests besides the breach lookup, so it reports what the system already knows from its last refresh. Only the apt path is tested on a real system.

| Item | How it's detected | Severity |
|---|---|---|
| Pending updates | apt: `apt list --upgradable`, lines with `-security` are security updates. dnf: `dnf -q -C check-update` (exit 100 = updates) and `dnf -q -C updateinfo list --security`. zypper: `zypper --no-refresh list-updates`. pacman: `pacman -Qu`. Unknown distro: not checked (info finding). Parsers are pure functions tested in `tests/`. | high if security updates; medium if updates and the distro can't mark security ones; low otherwise |
| Reboot pending | `/var/run/reboot-required` (Debian/Ubuntu), `needs-restarting -r` exit 1 (Fedora/RHEL), `zypper needs-rebooting` exit 102 (openSUSE), or the running kernel's `/usr/lib/modules/<release>` is gone (any distro; skipped on WSL) | medium |
| Automatic updates | apt: `/etc/apt/apt.conf.d/20auto-upgrades` contains `Unattended-Upgrade "1"`. dnf: a `dnf-automatic*`/`dnf5-automatic` timer is enabled, or GNOME Software `download-updates` is true. Others: not judged (rolling distros deliberately don't auto-upgrade). | medium if known to be off |
| Firewall | `/etc/ufw/ufw.conf` has `ENABLED=yes` (world-readable, unlike `ufw status`), or `systemctl is-active` for `firewalld`, `nftables` or `iptables`. Raw nftables rules need root, so with no known frontend the state is "unknown". | medium if off and something listens, low if off; unknown: low if something listens, else info |
| Exposed services | `psutil.net_connections` in `LISTEN` state on non-loopback addresses (de-duplicated) | listed |
| SSH server | port 22 listening. The disable command uses the `ssh` unit on Debian/Ubuntu, `sshd` elsewhere. Reads `/etc/ssh/sshd_config` plus `sshd_config.d/*.conf` with **first value wins**, like sshd. `PasswordAuthentication` defaults to yes. | medium if passwords are allowed, high for root login with password |
| Disk encryption | `lsblk -J -o NAME,TYPE,MOUNTPOINT`: walks the tree to the `/` mount and checks for a `crypt` ancestor | medium if not encrypted |
| Screen lock (GNOME only) | `gsettings` `org.gnome.desktop.screensaver lock-enabled`; `session idle-delay` 0 or over 900 s | medium / low |
| Secure Boot | `mokutil --sb-state` | low if disabled |
| Home permissions | `$HOME` mode has any "other" bits | low |

## Windows
| Item | How | Severity |
|---|---|---|
| Firewall profiles | `Get-NetFirewallProfile`; any profile off = firewall off. The adapter sets `off_severity="high"`: it's on by default, so "off" is unusual and malware sometimes disables it. | high if off; info "Couldn't read the Windows Firewall status" if the query fails |
| UAC | registry `…\Policies\System` `EnableLUA` = 0 or `ConsentPromptBehaviorAdmin` = 0 | high |
| Remote Desktop | `Terminal Server\fDenyTSConnections` = 0 | medium |
| Updates | newest `Get-HotFix` `InstalledOn` more than 40 days ago (`Updates.last_update_days`) | high |
| BitLocker | `Get-BitLockerVolume -MountPoint $env:SystemDrive` (needs admin; silently skipped otherwise) | medium if not `On` |
| Exposed services | same psutil listing | listed |

If nothing is found, the check adds an info "No hardening problems found", so the card never looks empty after a run.
