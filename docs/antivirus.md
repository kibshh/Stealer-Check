# Antivirus: ClamAV (Linux) and Microsoft Defender (Windows)

**Code:** `seccon/checks/malware.py` (findings) and `Platform.antivirus_scan()`: ClamAV in `seccon/platforms/linux/base.py`, Defender in `seccon/platforms/windows/base.py`. The adapter returns an `AntivirusReport` (issues, detections, data); the check rates detections the same way on every OS: PUA → medium, removed → high, otherwise critical. Two registered checks: `malware_quick` (quick=True) and `malware_full` (quick=False).

## Linux: ClamAV
1. `clamscan` is missing → `skipped`, with a **medium** "No virus scanner installed" finding and the install command for the detected package manager (`Platform.install_hint`), plus `sudo freshclam` for the first signature download.
2. **Signature age:** the newest mtime of `/var/lib/clamav/{daily,main}.{cvd,cld}`. Missing means skipped, with the freshclam advice. Older than 3 days is a medium finding.
3. **Targets** (`seccon/knowledge/configs/malware/clamav_folders.toml`)
   - quick: `~/Downloads`, `~/Desktop`, `~/.config/autostart`, `~/.local/bin`, `~/.local/share/applications`, `/tmp`, `/var/tmp`, `/dev/shm`, plus `extra_scan_paths` from Settings (only paths that exist)
   - full: `~` (home), `/tmp`, `/var/tmp`, `/dev/shm`
4. Command: `clamscan -r --max-filesize=200M --max-scansize=400M --cross-fs=no <targets>`, run through `util.run_lines()`, which hands over each output line as it arrives. There's deliberately no `-i`: clamscan prints one `path: OK` line per file, so the scan's progress is known. `--cross-fs=no` avoids descending into mounted drives and network shares. Timeouts are 1 h (quick) and 24 h (full; 6 h wasn't enough for a large home folder).
5. Parsing (`ClamProgress`): lines `^<path>: <signature> FOUND$` are detections, and `OK` / `Empty file` lines count as scanned files per top-level folder. The summary block (`Scanned files`, `Infected files`, `Time`, `Data scanned`) goes into `data.summary`. Exit codes: 0 clean, 1 found, 2 errors (usually unreadable files, shown as a message).
   - **On timeout** the process is killed, but the results so far are kept. Detections found so far become normal findings. A medium finding, "Antivirus scan stopped at the time limit before finishing", lists the files scanned, the folders finished, the folder it stopped in (with the last file), and the top-level folders never reached, plus a `clamscan -r -i …` command for the rest. `data.progress` holds the same facts. Because clamscan buffers its output, the last few files before the kill may be missing from the count.
6. Severity: signatures starting with `PUA.` or `Heuristics.Phishing` → medium, everything else → **critical**, with the incident advice.

`clamscan` loads the whole signature database each run (~30 s, ~1 GB RAM). That's acceptable for occasional scans. Using `clamd` with `clamdscan --fdpass` would be faster if scans ever become frequent.

## Windows: Microsoft Defender (PowerShell)
1. `Get-MpComputerStatus`: AntivirusEnabled and RealTimeProtectionEnabled off → critical. Tamper protection off → high. Signatures older than 3 days → medium.
2. `Get-MpPreference` exclusions (path, process, extension): any real entry is **high**, because malware adds exclusions. Non-admin sessions get `N/A: Must be an administrator…` strings, which are ignored.
3. `Start-MpScan -ScanType QuickScan|FullScan`, falling back to `MpCmdRun.exe -Scan -ScanType 1|2`.
4. Detection history: `Get-MpThreatDetection` joined with `Get-MpThreat` names (last 30). Not remediated → critical, remediated → high (it was there, so passwords may be exposed).

Some of these calls need an elevated console. Failures turn into messages, not errors.
