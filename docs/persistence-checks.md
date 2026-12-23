# Persistence (autostart) checks

**Code:** `seccon/checks/persistence.py` (rating), `Platform.autostart_entries()` in `seccon/platforms/linux/base.py` and `windows/base.py` (listing), `suspicious_reasons()` in `seccon/util.py`. **Data:** patterns and locations in `seccon/knowledge/configs/malware/`

Each location produces items `{where, name, command, path, base}`. The final severity is **high** if `suspicious_reasons(command)` matches anything; otherwise it's the location's `base` severity.

## Suspicious command patterns (`malware/suspicious_commands.toml`)
`curl|wget … | sh`, `base64 -d`, `/dev/tcp/` and `nc -e` reverse shells, `python -c`, anything in `/tmp`, `/var/tmp` or `/dev/shm`, `LD_PRELOAD`, PowerShell `-enc` / `-w hidden` / `IEX` / `DownloadString` / `FromBase64String`, `mshta`, `wscript`/`cscript`, `regsvr32 /i:http`, `rundll32` loading from AppData/Temp/Public/ProgramData, paths under Temp or Public, and script extensions `.vbs .js .hta .wsf .scr`. Each pattern carries a plain-language reason that's shown to the user. Patterns are Python regexes matched case-insensitively. The shell startup files and system folders are in `malware/linux_autostart.toml`, the Windows Run keys in `malware/windows_autostart.toml`.

## Linux locations
| Location | Base severity |
|---|---|
| `~/.config/autostart/*.desktop` (`Exec=`; `Hidden=true` is ignored) | low |
| `~/.config/systemd/user/*.service|*.timer` (`Exec*=` lines) | medium (users rarely create these by hand) |
| `crontab -l` | low |
| `~/.bashrc .profile .zshrc …`: only lines matching a suspicious pattern, or `alias sudo/su/ssh/passwd=` (high: password-capturing trick) | info/high |
| `/etc/xdg/autostart`, `/etc/systemd/system`, `/etc/cron.*`, `/etc/profile.d`: **only files not owned by any installed package** | low |
| `/etc/ld.so.preload` non-empty | critical (classic userland rootkit) |
| `~/.ssh/authorized_keys` with keys | medium |

**Package ownership** (`unowned()`, implemented per distro adapter), so files installed by the distribution aren't flagged. Symlinks (e.g. `*.wants/` enablement links) are skipped.
- dpkg (Debian, Ubuntu, Mint): `dpkg_owned()` in `platforms/linux/debian.py` reads every `/var/lib/dpkg/info/*.list` once and keeps the lines under the interesting prefixes. That's much faster than running `dpkg -S` per file.
- rpm (Fedora, openSUSE, RHEL): one `rpm -qf <all candidate files>` call (`query_unowned` in `platforms/linux/base.py`).
- pacman (Arch and derivatives): one `pacman -Qo <all candidate files>` call.
- `parse_unowned()` (in `platforms/linux/base.py`) reads the "not owned" lines from rpm and pacman output (tested in `tests/`).
- Generic Linux adapter (no known package database): the files are still listed, as **info** ("package ownership unknown"), because the check can't tell distribution files from added ones. Entries matching a suspicious pattern are still raised to high.

The dpkg path is tested on Ubuntu; the rpm and pacman paths are not yet tested on a real system.

## Windows locations
| Location | Base |
|---|---|
| `HKCU`/`HKLM` `…\CurrentVersion\Run`, `RunOnce`, `WOW6432Node\…\Run` | low |
| `Winlogon` `Shell` ≠ `explorer.exe` or `Userinit` ≠ the default | high |
| Startup folders (user + all users): scripts and `.exe` | high; other files low |
| Scheduled tasks outside `\Microsoft\`, via `Get-ScheduledTask` → JSON | low |

## Output
Critical, high and medium items become individual findings, and the rest become one "N normal-looking entries" info finding. The full table is in `data.items` on the Device page, sorted by severity, so the user can check that they recognise everything.
