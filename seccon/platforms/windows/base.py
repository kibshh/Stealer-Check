"""Windows: registry, PowerShell (Defender, firewall, BitLocker, scheduled tasks,
Authenticode). winreg is imported inside methods so this module loads on any OS.
Written but not yet run on a real Windows machine."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from ...util import HOME, env_path, powershell, run
from ..base import AntivirusReport, Firewall, Issue, Platform, Updates


def _ps_json(script: str, timeout: float = 60):
    """Run PowerShell that ends in ConvertTo-Json; returns the parsed value or None."""
    rc, out, _ = powershell(script, timeout=timeout)
    if rc != 0 or not out.strip():
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value] if value else []


class WindowsPlatform(Platform):
    family = "windows"

    @property
    def name(self) -> str:
        return "Windows"

    # ---- updates ------------------------------------------------------------------
    def upgrade_hint(self) -> str:
        return "Settings → Windows Update → Check for updates."

    def pending_updates(self) -> Updates | None:
        # Windows doesn't list pending updates without admin; report days since the last installed one
        rc, out, _ = powershell("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToString('s')", timeout=90)
        if rc != 0 or not out.strip():
            return None
        try:
            return Updates(last_update_days=(datetime.now() - datetime.fromisoformat(out.strip())).days)
        except ValueError:
            return None

    # ---- hardening -----------------------------------------------------------------
    def firewall(self) -> Firewall:
        profiles = _as_list(_ps_json("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"))
        if not profiles:
            return Firewall(None, "Windows Firewall", detail="Get-NetFirewallProfile returned nothing.",
                            enable_hint="Open Windows Security → Firewall & network protection and check that every network says the firewall is on.")
        off = [p["Name"] for p in profiles if not p.get("Enabled")]
        # On by default, so "off" is unusual and malware sometimes turns it off: always high.
        return Firewall(not off, "Windows Firewall", detail="Off for: " + ", ".join(off) if off else "",
                        enable_hint="Windows Security → Firewall & network protection → turn on for all networks.",
                        off_severity="high")

    def disk_encrypted(self) -> bool | None:
        rc, out, _ = powershell("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString()", timeout=60)
        if rc != 0 or not out.strip():  # needs admin; unknown otherwise
            return None
        return out.strip() == "On"

    disk_encryption_hint = "Settings → Privacy & security → Device encryption (or BitLocker) → On. Save the recovery key in your password manager."

    def os_specific_hardening(self, listening: list[dict]) -> list[Issue]:
        import winreg

        issues = []
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\System") as k:
                lua, _ = winreg.QueryValueEx(k, "EnableLUA")
                consent, _ = winreg.QueryValueEx(k, "ConsentPromptBehaviorAdmin")
            if not lua or consent == 0:
                issues.append(Issue("high", "User Account Control (UAC) is disabled or silent", "Programs can get admin rights without asking.",
                                    "Search 'UAC' in Start → Change User Account Control settings → set to the default (second from top)."))
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"System\CurrentControlSet\Control\Terminal Server") as k:
                deny, _ = winreg.QueryValueEx(k, "fDenyTSConnections")
            if deny == 0:
                issues.append(Issue("medium", "Remote Desktop is enabled", "", "Settings → System → Remote Desktop → Off (unless you use it)."))
        except OSError:
            pass
        return issues

    # ---- autostart --------------------------------------------------------------------
    def autostart_entries(self) -> list[dict]:
        import winreg

        items: list[dict] = []
        run_keys = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"]
        for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for key in run_keys:
                try:
                    with winreg.OpenKey(hive, key) as k:
                        i = 0
                        while True:
                            try:
                                name, val, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            items.append({"where": f"Registry {hname}\\…\\{key.rsplit(chr(92), 1)[-1]}", "name": name,
                                          "command": str(val), "path": f"{hname}\\{key}", "base": "low"})
                            i += 1
                except OSError:
                    pass
        # Winlogon hijack
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon") as k:
                for vn, expected in (("Shell", "explorer.exe"), ("Userinit", r"c:\windows\system32\userinit.exe,")):
                    try:
                        v, _ = winreg.QueryValueEx(k, vn)
                        if str(v).strip().lower() != expected:
                            items.append({"where": "Winlogon", "name": vn, "command": str(v), "path": "HKLM\\…\\Winlogon", "base": "high",
                                          "reason": "Windows logon program was changed"})
                    except OSError:
                        pass
        except OSError:
            pass
        startup_dirs = [
            (env_path("APPDATA") or HOME) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            (env_path("PROGRAMDATA") or Path("C:/ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp",
        ]
        for d in startup_dirs:
            if d.is_dir():
                for f in d.iterdir():
                    if f.name.lower() == "desktop.ini":
                        continue
                    base = "high" if f.suffix.lower() in (".vbs", ".js", ".jse", ".bat", ".cmd", ".ps1", ".hta", ".exe", ".scr") else "low"
                    items.append({"where": "Startup folder", "name": f.name, "command": str(f), "path": str(d), "base": base,
                                  **({"reason": "script/program placed directly in the Startup folder"} if base == "high" else {})})
        tasks = _ps_json(
            "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | ForEach-Object { "
            "[pscustomobject]@{Name=$_.TaskName; Path=$_.TaskPath; State=$_.State.ToString(); "
            "Cmd=(($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join ' ; ')} } | ConvertTo-Json -Compress",
            timeout=90)
        for t in _as_list(tasks):
            items.append({"where": "Scheduled task", "name": f"{t.get('Path', '')}{t.get('Name', '')}",
                          "command": t.get("Cmd") or "", "path": "Task Scheduler", "base": "low"})
        return items

    # ---- antivirus: Microsoft Defender ---------------------------------------------------
    def antivirus_scan(self, full: bool, extra_paths: list[str]) -> AntivirusReport:
        rep = AntivirusReport()
        status = _ps_json(
            "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
            "IsTamperProtected,AntivirusSignatureAge,QuickScanAge,FullScanAge | ConvertTo-Json -Compress") or {}
        rep.data["defender"] = status
        if not status:
            rep.issues.append(Issue("high", "Could not read Microsoft Defender status", "",
                                    "Open Windows Security → Virus & threat protection. If another antivirus is installed, use its scanner."))
        else:
            if not status.get("AntivirusEnabled") or not status.get("RealTimeProtectionEnabled"):
                rep.issues.append(Issue("critical", "Defender real-time protection is OFF", "Malware often switches it off.",
                                        "Windows Security → Virus & threat protection → Manage settings → turn Real-time protection on."))
            if status.get("IsTamperProtected") is False:
                rep.issues.append(Issue("high", "Defender tamper protection is OFF", "",
                                        "Windows Security → Virus & threat protection → Manage settings → Tamper Protection: On."))
            if (status.get("AntivirusSignatureAge") or 0) > 3:
                rep.issues.append(Issue("medium", f"Defender signatures are {status['AntivirusSignatureAge']} days old", "",
                                        "Windows Security → Protection updates → Check for updates."))
        excl = _ps_json("$p = Get-MpPreference; @{Path=$p.ExclusionPath; Proc=$p.ExclusionProcess; Ext=$p.ExclusionExtension} | ConvertTo-Json -Compress") or {}
        real = [x for v in excl.values() for x in _as_list(v) if x and "N/A" not in str(x)]
        if real:
            rep.issues.append(Issue("high", "Defender has exclusions", "\n".join(map(str, real[:20])),
                                    "Malware adds exclusions so Defender ignores it. Remove any you didn't add: "
                                    "Windows Security → Virus & threat protection → Manage settings → Exclusions."))
        scan_type = "FullScan" if full else "QuickScan"
        rc, out, err = powershell(f"Start-MpScan -ScanType {scan_type}", timeout=6 * 3600 if full else 3600)
        if rc != 0:
            mp = Path("C:/Program Files/Windows Defender/MpCmdRun.exe")
            if mp.exists():
                rc, out, err = run([str(mp), "-Scan", "-ScanType", "2" if full else "1"], timeout=6 * 3600 if full else 3600)
        rep.data["scan_rc"] = rc
        if rc != 0:
            rep.message = "Scan could not be started (may need to run the console as administrator): " + (err or out).strip()[:200]
        threats = _as_list(_ps_json(
            "$t = @{}; Get-MpThreat | ForEach-Object { $t[[string]$_.ThreatID] = $_.ThreatName }; "
            "Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 30 | ForEach-Object { "
            "[pscustomobject]@{Name=$t[[string]$_.ThreatID]; When=$_.InitialDetectionTime.ToString('s'); Res=($_.Resources -join '; '); Ok=$_.ActionSuccess} } | ConvertTo-Json -Compress"))
        rep.data["threats"] = threats
        for t in threats:
            rep.infected.append({"file": t.get("Res", ""), "signature": f"{t.get('Name') or 'a threat'} ({t.get('When', '')[:10]})",
                                 "pua": False, "removed": bool(t.get("Ok"))})
        if status:
            rep.clean_detail = f"{scan_type} finished." if rc == 0 else ""
        return rep

    # ---- processes -------------------------------------------------------------------------
    def classify_exe(self, exe: str) -> tuple[str, str] | None:
        if not exe:
            return None
        low = exe.lower().replace("\\", "/")
        if "/appdata/local/temp/" in low or "/windows/temp/" in low or "/users/public/" in low:
            return ("high", "runs from a temporary or public folder")
        if "/downloads/" in low:
            return ("medium", "runs directly from Downloads")
        if "/appdata/roaming/" in low or low.count("/") <= 3 and "/programdata/" in low:
            return ("unsigned?", "runs from AppData\\Roaming or ProgramData")
        return None

    def review_unsigned(self, flagged: list[dict]) -> None:
        """Authenticode check for programs in AppData/ProgramData: signed → low, unsigned → high."""
        unknown = [f for f in flagged if f["severity"] == "unsigned?"]
        paths = sorted({f["exe"] for f in unknown})[:60]
        sigs: dict[str, str] = {}
        if paths:
            ps_list = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
            items = _as_list(_ps_json(
                f"@({ps_list}) | ForEach-Object {{ $s = Get-AuthenticodeSignature -FilePath $_; "
                "[pscustomobject]@{Path=$_; Status=$s.Status.ToString(); Signer=$s.SignerCertificate.Subject} } | ConvertTo-Json -Compress",
                timeout=120))
            sigs = {i["Path"]: f"{i['Status']} {i.get('Signer') or ''}".strip() for i in items}
        for f in unknown:
            sig = sigs.get(f["exe"], "")
            f["signature"] = sig
            f["severity"] = "low" if sig.startswith("Valid") else "high"
            f["reason"] += " and is signed by " + sig.split("CN=")[-1].split(",")[0] if sig.startswith("Valid") else " and is NOT digitally signed"

    # ---- browsers ----------------------------------------------------------------------------
    def chromium_roots(self) -> list[tuple[str, Path]]:
        local = env_path("LOCALAPPDATA") or HOME / "AppData" / "Local"
        return [
            ("Chrome", local / "Google" / "Chrome" / "User Data"),
            ("Edge", local / "Microsoft" / "Edge" / "User Data"),
            ("Brave", local / "BraveSoftware" / "Brave-Browser" / "User Data"),
            ("Chromium", local / "Chromium" / "User Data"),
        ]

    def firefox_roots(self) -> list[Path]:
        roaming = env_path("APPDATA") or HOME / "AppData" / "Roaming"
        return [roaming / "Mozilla" / "Firefox"]

    def forced_extension_policies(self) -> list[str]:
        import winreg

        forced: list[str] = []
        keys = [r"Software\Policies\Google\Chrome", r"Software\Policies\Microsoft\Edge",
                r"Software\Policies\BraveSoftware\Brave", r"Software\Policies\Chromium",
                r"Software\Policies\Mozilla\Firefox"]
        for hive, hname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            for base in keys:
                for sub in ("ExtensionInstallForcelist", r"Extensions\Install"):
                    try:
                        with winreg.OpenKey(hive, base + "\\" + sub) as k:
                            i = 0
                            while True:
                                try:
                                    _, val, _ = winreg.EnumValue(k, i)
                                except OSError:
                                    break
                                forced.append(f"{hname}\\{base}\\{sub}: {val}")
                                i += 1
                    except OSError:
                        pass
                try:
                    with winreg.OpenKey(hive, base) as k:
                        val, _ = winreg.QueryValueEx(k, "ExtensionSettings")
                        for ext_id, s in json.loads(val).items():
                            if isinstance(s, dict) and s.get("installation_mode") in ("force_installed", "normal_installed"):
                                forced.append(f"{hname}\\{base}\\ExtensionSettings: {ext_id}")
                except (OSError, ValueError):
                    pass
        return forced

    # ---- credential files ------------------------------------------------------------------------
    def app_credential_paths(self) -> list[tuple[str, Path]]:
        roaming = env_path("APPDATA") or HOME / "AppData" / "Roaming"
        return [
            ("Telegram Desktop session", roaming / "Telegram Desktop" / "tdata"),
            ("Discord desktop session", roaming / "discord" / "Local Storage"),
            ("FileZilla saved servers (plaintext passwords)", roaming / "FileZilla" / "sitemanager.xml"),
            ("Exodus wallet", roaming / "Exodus"),
            ("Electrum wallet", roaming / "Electrum" / "wallets"),
            ("Steam session", Path("C:/Program Files (x86)/Steam/config/loginusers.vdf")),
        ]
