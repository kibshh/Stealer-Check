# System hardening check

**Code:** `seccon/checks/hardening.py`. Everything here works without root.

## Linux
| Item | How it's detected | Severity |
|---|---|---|
| Pending updates | `apt list --upgradable`. Lines containing `-security` are security updates. | high if any security updates, low otherwise |
| Reboot pending | `/var/run/reboot-required` exists | medium |
| Automatic updates | `/etc/apt/apt.conf.d/20auto-upgrades` contains `Unattended-Upgrade "1"` | medium if missing |
| Firewall | `/etc/ufw/ufw.conf` has `ENABLED=yes` (world-readable, unlike `ufw status`, which needs root) | medium if off and something listens, low if off |
| Exposed services | `psutil.net_connections` in `LISTEN` state on non-loopback addresses (de-duplicated) | listed |
| SSH server | port 22 listening. Reads `/etc/ssh/sshd_config` plus `sshd_config.d/*.conf` with **first value wins**, like sshd. `PasswordAuthentication` defaults to yes. | medium if passwords are allowed, high for root login with password |
| Disk encryption | `lsblk -J -o NAME,TYPE,MOUNTPOINT`: walks the tree to the `/` mount and checks for a `crypt` ancestor | medium if not encrypted |
| Screen lock | `gsettings` `org.gnome.desktop.screensaver lock-enabled`; `session idle-delay` 0 or over 900 s | medium / low |
| Secure Boot | `mokutil --sb-state` | low if disabled |
| Home permissions | `$HOME` mode has any "other" bits | low |

## Windows
| Item | How | Severity |
|---|---|---|
| Firewall profiles | `Get-NetFirewallProfile` | high per disabled profile |
| UAC | registry `…\Policies\System` `EnableLUA` = 0 or `ConsentPromptBehaviorAdmin` = 0 | high |
| Remote Desktop | `Terminal Server\fDenyTSConnections` = 0 | medium |
| Updates | newest `Get-HotFix` `InstalledOn` more than 40 days ago | high |
| BitLocker | `Get-BitLockerVolume -MountPoint $env:SystemDrive` (needs admin; silently skipped otherwise) | medium if not `On` |
| Exposed services | same psutil listing | listed |

If nothing is found, the check adds an info "No hardening problems found", so the card never looks empty after a run.
