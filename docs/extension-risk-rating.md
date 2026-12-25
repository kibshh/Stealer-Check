# Extension risk rating and policy detection

**Code:** `seccon/checks/browser_extensions.py`; force-install policy locations from `Platform.forced_extension_policies()` (policy JSON files on Linux, registry on Windows). **Data:** `seccon/knowledge/configs/extensions/` (dangerous permissions, "all websites" patterns, password manager IDs, policy locations)

## Collecting Chromium extensions
1. `<profile>/Extensions/<id>/<version>/manifest.json`. When several version folders exist, the newest by mtime wins.
2. Extensions loaded unpacked (developer mode) live elsewhere. They're found in `extensions.settings[id]` with `location == 4` and a `path`.
3. Settings give `location` (1 = store/user, 2/3 = external file/registry, 4 = unpacked, 5/10 = component and therefore skipped, 6/7 = policy, 8 = command line), `from_webstore`, `state` and `disable_reasons`.
4. Localised names like `__MSG_appName__` are resolved from `_locales/<lang>/messages.json` (keys are case-insensitive).
5. Permissions: `permissions` entries containing `/` or `<all_urls>` are host patterns. `host_permissions` and all `content_scripts[].matches` are added to the hosts.

**Sideloaded** = location 4 or 8, or location 2/3 without a store update URL (`update_url` on google.com or microsoft.com).

## Collecting Firefox extensions
From `<profile>/extensions.json → addons[]`, with `type == "extension"`. Built-in and system locations are skipped. `userPermissions.permissions` / `.origins` give the permissions and hosts. `location != "app-profile"` means it was installed by something other than you (sideloaded). `signedState <= 0` means unsigned.

## Rating (`_rate`)
| Condition | Severity |
|---|---|
| sideloaded or unsigned | high |
| access to all sites **and** a dangerous permission | medium |
| access to all sites, **or** a dangerous permission | low |
| otherwise | info |

"All sites" means `<all_urls>`, `*://*/*`, `http(s)://*/*` and similar. Dangerous permissions (`extensions/dangerous_permissions.toml`, each with the text shown after "can …"): `cookies`, `debugger`, `nativeMessaging`, `proxy`, `webRequestBlocking`, `management`, `clipboardRead`, `privacy`, `webAuthenticationProxy`, `declarativeNetRequestWithHostAccess`. Disabled extensions are capped at low.

Medium and high become individual findings. Low "reads every website" extensions are grouped into one finding per profile.

**Password managers** (Bitwarden, 1Password, LastPass and Dashlane IDs in `extensions/password_managers.toml`) get a dedicated **info** finding instead. Their permissions are expected, so the advice is about vault timeout, and about using the vault only on the phone while the computer might be infected (keeping the extension is fine once the Device scans are clean).

## Force-install policies
Malware (especially on Windows) installs extensions via enterprise policy so the user can't remove them. The check looks for:
- Linux: `/etc/opt/chrome`, `/etc/chromium`, `/etc/chromium-browser`, `/etc/opt/edge` and `/etc/brave` `policies/managed/*.json`, plus Firefox `policies.json` in `/etc/firefox/policies/` and `/usr/lib/firefox/distribution/`.
- Windows: `HKLM` and `HKCU` `Software\Policies\{Google\Chrome, Microsoft\Edge, BraveSoftware\Brave, Chromium, Mozilla\Firefox}`, subkeys `ExtensionInstallForcelist` and `Extensions\Install`, and the JSON value `ExtensionSettings`.

Only **extension install** entries (`ExtensionInstallForcelist`, `installation_mode` force/normal_installed, Firefox `Extensions.Install`) are flagged, as **high**. Other policies are ignored: Ubuntu's Firefox snap ships its own `policies.json` for update control.
