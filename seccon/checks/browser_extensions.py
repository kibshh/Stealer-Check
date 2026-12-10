"""Browser extensions and forced-install policies.

Malicious or hijacked extensions can read every page and steal session
cookies. Infostealers on Windows also force-install extensions through
browser policies, so those are checked too."""
from __future__ import annotations

import json
from pathlib import Path

from ..browsers import Profile, chromium_prefs, discover, read_json
from ..models import CheckResult
from ..util import PLATFORM
from . import register

BROAD = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "file:///*"}
DANGEROUS = {
    "cookies": "read your login cookies",
    "debugger": "fully control pages via the debugger",
    "nativeMessaging": "talk to programs installed on your computer",
    "proxy": "route your traffic through a proxy",
    "webRequestBlocking": "intercept and modify web traffic",
    "management": "manage other extensions",
    "clipboardRead": "read your clipboard",
    "privacy": "change privacy settings",
    "webAuthenticationProxy": "intercept passkey/WebAuthn logins",
    "declarativeNetRequestWithHostAccess": "rewrite web traffic",
}
NOTABLE = {"webRequest", "history", "tabs", "scripting", "downloads", "browsingData", "topSites", "pageCapture", "tabCapture", "desktopCapture", "identity"}

PASSWORD_MANAGERS = {
    "nngceckbapebfimnlniiiahkandclblb",            # Bitwarden (Chrome Web Store)
    "jbkfoedolllekgbhcbcoahefnbanhhlh",            # Bitwarden (Edge Add-ons)
    "{446900e4-71c2-419f-a6a7-df9c091e268b}",      # Bitwarden (Firefox)
    "aeblfdkhhhdcdjpifhhbdiojplfjncoa",            # 1Password
    "{d634138d-c276-4fc8-924b-40a0ea21d284}",      # 1Password (Firefox)
    "hdokiejnpimakedhajhdlcegeplioahd",            # LastPass
    "fdjamakpfbbddfjaooikfcpapjohcfmg",            # Dashlane
}

# Chromium "location" values
LOC = {1: "Web Store / user", 2: "external file", 3: "external registry", 4: "unpacked (developer mode)",
       5: "component", 6: "external policy", 7: "external policy download", 8: "command line", 10: "external component"}


def _resolve_name(name: str, ext_dir: Path, manifest: dict) -> str:
    if not name.startswith("__MSG_"):
        return name
    key = name[6:-2]
    loc = manifest.get("default_locale", "en")
    for lang in ("en", "en_US", "en_GB", loc):
        msgs = read_json(ext_dir / "_locales" / lang / "messages.json")
        for k, v in msgs.items():
            if k.lower() == key.lower():
                return v.get("message", name)
    return name


def _hosts_broad(hosts: list[str]) -> bool:
    for h in hosts:
        if h in BROAD or h.startswith("*://*/") or h.startswith("http://*/") or h.startswith("https://*/"):
            return True
    return False


def _rate(perms: list[str], hosts: list[str], sideloaded: bool, unsigned: bool) -> tuple[str, list[str]]:
    reasons = []
    broad = _hosts_broad(hosts)
    if broad:
        reasons.append("can read and change data on all websites")
    for p in perms:
        if p in DANGEROUS:
            reasons.append(f"can {DANGEROUS[p]}")
    if sideloaded:
        reasons.append("not installed from the official store")
    if unsigned:
        reasons.append("not signed by Mozilla")
    if sideloaded or unsigned:
        return "high", reasons
    if broad and any(p in DANGEROUS for p in perms):
        return "medium", reasons
    if broad or any(p in DANGEROUS for p in perms):
        return "low", reasons
    return "info", reasons


def _chromium_extensions(profile: Profile) -> list[dict]:
    prefs = chromium_prefs(profile)
    settings = prefs.get("extensions", {}).get("settings", {})
    exts_dir = profile.path / "Extensions"
    found: dict[str, tuple[Path, dict]] = {}
    if exts_dir.is_dir():
        for idd in exts_dir.iterdir():
            versions = [v for v in idd.iterdir() if (v / "manifest.json").exists()] if idd.is_dir() else []
            if versions:
                vdir = max(versions, key=lambda v: v.stat().st_mtime)
                found[idd.name] = (vdir, read_json(vdir / "manifest.json"))
    for ext_id, st in settings.items():
        if ext_id not in found and st.get("location") == 4 and st.get("path"):
            p = Path(st["path"])
            if (p / "manifest.json").exists():
                found[ext_id] = (p, read_json(p / "manifest.json"))
    out = []
    for ext_id, (vdir, manifest) in found.items():
        st = settings.get(ext_id, {})
        loc = st.get("location", 1)
        if loc in (5, 10) or manifest.get("theme"):
            continue
        perms = [p for p in manifest.get("permissions", []) if isinstance(p, str)]
        hosts = [p for p in perms if "/" in p or p == "<all_urls>"]
        perms = [p for p in perms if p not in hosts]
        hosts += manifest.get("host_permissions", [])
        for cs in manifest.get("content_scripts", []):
            hosts += cs.get("matches", [])
        update_url = manifest.get("update_url", "")
        from_store = bool(st.get("from_webstore")) or "google.com" in update_url or "microsoft.com" in update_url
        sideloaded = loc in (4, 8) or (loc in (2, 3) and not from_store)
        enabled = not st.get("disable_reasons") and st.get("state", 1) != 0
        sev, reasons = _rate(perms, hosts, sideloaded, False)
        out.append({
            "id": ext_id,
            "name": _resolve_name(manifest.get("name", ext_id), vdir, manifest),
            "version": manifest.get("version", ""),
            "enabled": enabled,
            "source": LOC.get(loc, str(loc)),
            "permissions": sorted(set(perms)),
            "hosts": sorted(set(hosts))[:10],
            "severity": sev if enabled else ("low" if sev != "info" else "info"),
            "reasons": reasons,
        })
    return out


def _firefox_extensions(profile: Profile) -> list[dict]:
    data = read_json(profile.path / "extensions.json")
    out = []
    for a in data.get("addons", []):
        if a.get("type") != "extension" or a.get("location") in (
            "app-builtin", "app-system-defaults", "app-system-addons", "app-builtin-addons", "app-system-share"
        ):
            continue
        up = a.get("userPermissions") or {}
        perms = up.get("permissions", [])
        hosts = up.get("origins", [])
        unsigned = (a.get("signedState") is not None and a.get("signedState", 2) <= 0)
        src = a.get("sourceURI") or ""
        # app-profile = installed by you into this profile; anything else
        # (app-system-local, app-global, ...) was dropped in by another program
        sideloaded = a.get("location") != "app-profile"
        sev, reasons = _rate(perms, hosts, sideloaded, unsigned)
        enabled = bool(a.get("active"))
        out.append({
            "id": a.get("id", ""),
            "name": (a.get("defaultLocale") or {}).get("name", a.get("id", "")),
            "version": a.get("version", ""),
            "enabled": enabled,
            "source": "addons.mozilla.org" if "addons.mozilla.org" in src else (a.get("location") or "unknown"),
            "permissions": sorted(set(perms)),
            "hosts": sorted(set(hosts))[:10],
            "severity": sev if enabled else ("low" if sev != "info" else "info"),
            "reasons": reasons,
        })
    return out


# ---- policies -------------------------------------------------------------------
def _policy_findings(res: CheckResult) -> None:
    forced: list[str] = []
    if PLATFORM == "linux":
        dirs = ["/etc/opt/chrome/policies/managed", "/etc/chromium/policies/managed",
                "/etc/chromium-browser/policies/managed", "/etc/opt/edge/policies/managed",
                "/etc/brave/policies/managed"]
        for d in map(Path, dirs):
            for f in (d.glob("*.json") if d.is_dir() else []):
                pol = read_json(f)
                for item in pol.get("ExtensionInstallForcelist", []):
                    forced.append(f"{f}: {item}")
                for ext_id, s in (pol.get("ExtensionSettings") or {}).items():
                    if isinstance(s, dict) and s.get("installation_mode") in ("force_installed", "normal_installed"):
                        forced.append(f"{f}: {ext_id}")
        for f in map(Path, ["/etc/firefox/policies/policies.json", "/usr/lib/firefox/distribution/policies.json"]):
            pol = read_json(f).get("policies", {})
            for url in (pol.get("Extensions") or {}).get("Install", []):
                forced.append(f"{f}: {url}")
            for ext_id, s in (pol.get("ExtensionSettings") or {}).items():
                if isinstance(s, dict) and s.get("installation_mode") in ("force_installed", "normal_installed"):
                    forced.append(f"{f}: {ext_id}")
    elif PLATFORM == "windows":
        import winreg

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
    res.data["forced_extensions"] = forced
    if forced:
        res.add("high", f"{len(forced)} extension(s) force-installed by a browser policy",
                "On a personal computer nothing should force-install extensions. Malware uses this so the extension can't be removed:\n"
                + "\n".join(forced[:15]),
                "Unless you set this up yourself (or it's a work machine), this is a strong sign of malware: run the antivirus scans, "
                "remove the policy entries (admin rights needed) and then the extension. Afterwards, from another device (e.g. your phone), change passwords "
                "and log out all sessions for your important accounts (see Accounts page).")


@register("browser_extensions", "Browser extensions", "browsers",
          "Lists extensions in Chrome, Edge, Brave and Firefox, rates their permissions, and looks for force-install policies.")
def check(ctx) -> CheckResult:
    res = CheckResult()
    profiles = discover()
    res.data["profiles"] = []
    for prof in profiles:
        exts = _chromium_extensions(prof) if prof.engine == "chromium" else _firefox_extensions(prof)
        exts.sort(key=lambda e: ["critical", "high", "medium", "low", "info"].index(e["severity"]))
        res.data["profiles"].append({"label": prof.label, "extensions": exts})
        for e in exts:
            if e["id"] in PASSWORD_MANAGERS:
                res.add("info", f"{prof.label}: password manager extension “{e['name']}” is installed",
                        "Its broad permissions are normal for a password manager. Note: if this computer gets infected while "
                        "the vault is unlocked, malware can read it.",
                        "Set the vault timeout to lock on browser restart (never 'never lock'). If you only use the password "
                        "manager on your phone, remove the extension.")
                e["severity"] = "info"
                continue
            if e["severity"] in ("high", "medium") and e["enabled"]:
                res.add(e["severity"], f"{prof.label}: review extension “{e['name']}”",
                        "It " + "; ".join(e["reasons"]) + ".",
                        "If you don't recognise it or don't really need it, remove it (browser menu → Extensions → Remove). "
                        "Extensions you keep should come from the official store and be widely used.")
        broad = [e["name"] for e in exts if e["enabled"] and any("all websites" in r for r in e["reasons"]) and e["severity"] == "low"]
        if broad:
            res.add("low", f"{prof.label}: {len(broad)} extension(s) can read every website",
                    ", ".join(broad),
                    "Fewer extensions = less risk. Keep only the ones you actively use (an ad blocker like uBlock Origin is fine).")
    if not profiles:
        res.message = "No Chrome, Edge, Brave or Firefox profiles found for this user."
    _policy_findings(res)
    return res
