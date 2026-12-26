# Infostealer process heuristics

**Code:** `seccon/checks/processes.py`; OS rules in the platform adapter (`process_exe`, `classify_exe`, `is_fake_kernel_thread`, `review_unsigned` in `seccon/platforms/linux/base.py` and `windows/base.py`)

Infostealers usually run for seconds to minutes, so a live check catches them only while they're active or persistent. Static checks (autostart, antivirus) cover the rest.

## 1. Executable location (`Platform.classify_exe`)
On Linux the path is read with `os.readlink(/proc/PID/exe)`, because psutil may hide the ` (deleted)` suffix.

| Linux | Severity |
|---|---|
| in `/tmp`, `/var/tmp`, `/dev/shm` | high (critical if also deleted) |
| in `~/Downloads` | medium |
| deleted, under `/usr`, `/opt`, `/snap`, `/lib`, `/bin`, `/sbin` | "outdated": a package update replaced it while it ran. One **low** "restart needed" finding. |
| deleted anywhere else | high (malware often deletes itself after starting) |

| Windows | Severity |
|---|---|
| `AppData\Local\Temp`, `Windows\Temp`, `Users\Public` | high |
| `Downloads` | medium |
| `AppData\Roaming`, or directly in `ProgramData` | Authenticode is checked: valid signature → low, unsigned → high |

The Windows signature check calls `Get-AuthenticodeSignature` once for up to 60 unique paths through `util.powershell`.

## 2. Fake kernel threads (Linux)
Kernel threads have no executable and show as `[kworker/0:1]`. A process whose command line looks like `[...]` but **has** an exe is pretending to be one: **critical**.

## 3. Non-browser readers of browser secrets
For every process except our own and those whose exe name is in `browsers.browser_programs()` (`knowledge/configs/browsers/programs.toml`), the check calls `psutil.Process.open_files()` and looks for open files named `Cookies`, `Login Data`, `Web Data`, `Local State`, `cookies.sqlite`, `logins.db`, `logins.json`, `key4.db`… (`knowledge/configs/browsers/secret_files.toml`) under a browser root. Any match is **critical**: this is exactly what a stealer does. Possible false positives are backup and sync tools, which is why the recommendation mentions checking the path.

Only processes of the same user (or all processes when run as admin) can be inspected. Access errors are skipped silently.

## 4. Network connections
`psutil.net_connections("inet")`, filtered to ESTABLISHED with a public remote address. A connection is flagged if its remote port is in `knowledge/configs/malware/backdoor_ports.toml` (Tor 9001/9050/9150, IRC 6667/6697, common RAT ports 4444/1337/31337…) or if its process was flagged high or critical above. All connections are kept in `data.connections` for the table on the Device page. On systems where listing needs admin rights, the check records a message and continues.
