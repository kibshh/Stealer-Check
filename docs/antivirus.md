# Antivirus: ClamAV (Linux) and Microsoft Defender (Windows)

**Code:** `seccon/checks/malware.py` (findings) and `Platform.antivirus_scan()`: ClamAV in `seccon/platforms/linux/base.py`, Defender in `seccon/platforms/windows/base.py`. The adapter returns an `AntivirusReport` (issues, detections, data); the check rates detections the same way on every OS: PUA → medium, removed → high, otherwise critical. Two registered checks: `malware_quick` (quick=True) and `malware_full` (quick=False).

## Linux: ClamAV
1. `clamscan` is missing → `skipped`, with a **medium** "No virus scanner installed" finding and the install command for the detected package manager (`Platform.install_hint`), plus `sudo freshclam` for the first signature download.
2. **Signature age:** the newest mtime of `/var/lib/clamav/{daily,main}.{cvd,cld}`. Missing means skipped, with the freshclam advice. Older than 3 days is a medium finding.
3. **Targets**
   - quick: `~/Downloads`, `~/Desktop`, `~/.config/autostart`, `~/.local/bin`, `~/.local/share/applications`, `/tmp`, `/var/tmp`, `/dev/shm`, plus `extra_scan_paths` from Settings (only paths that exist)
   - full: `$HOME`, `/tmp`, `/var/tmp`, `/dev/shm`
4. Command: `clamscan -r -i --max-filesize=200M --max-scansize=400M --cross-fs=no <targets>`. `-i` prints only infected files. `--cross-fs=no` avoids descending into mounted drives and network shares. Timeouts are 1 h (quick) and 6 h (full).
5. Parsing: lines `^<path>: <signature> FOUND$` are detections, and the summary block (`Scanned files`, `Infected files`, `Time`, `Data scanned`) goes into `data.summary`. Exit codes: 0 clean, 1 found, 2 errors (usually unreadable files, shown as a message).
6. Severity: signatures starting with `PUA.` or `Heuristics.Phishing` → medium, everything else → **critical**, with the incident advice.

`clamscan` loads the whole signature database each run (~30 s, ~1 GB RAM). That's acceptable for occasional scans. Using `clamd` with `clamdscan --fdpass` would be faster if scans ever become frequent.

## Windows: Microsoft Defender (PowerShell)
1. `Get-MpComputerStatus`: AntivirusEnabled and RealTimeProtectionEnabled off → critical. Tamper protection off → high. Signatures older than 3 days → medium.
2. `Get-MpPreference` exclusions (path, process, extension): any real entry is **high**, because malware adds exclusions. Non-admin sessions get `N/A: Must be an administrator…` strings, which are ignored.
3. `Start-MpScan -ScanType QuickScan|FullScan`, falling back to `MpCmdRun.exe -Scan -ScanType 1|2`.
4. Detection history: `Get-MpThreatDetection` joined with `Get-MpThreat` names (last 30). Not remediated → critical, remediated → high (it was there, so passwords may be exposed).

Some of these calls need an elevated console. Failures turn into messages, not errors.
