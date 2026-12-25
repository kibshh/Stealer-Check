# Project context

## Why it exists
Accounts are increasingly hijacked without the password: **infostealer** malware copies browser session cookies, saved passwords and app tokens, and the attacker simply reuses them. This console gives an ordinary user one local place to:
1. find out whether their computer is (still) infected,
2. see what an infostealer could take (sessions, browser passwords, tokens, wallets),
3. find where their email addresses are used or have leaked,
4. move every account to unique generated passwords in a password manager, and keep the habit going.

It's meant to be usable by anyone who clones the repo, on Linux or Windows. Don't build in assumptions about a specific person, password manager, phone or incident.

## Design principles
- **The console is advisory.** It finds problems and explains fixes. The user changes passwords, sessions and 2FA in each site's own app or website.
- **Account changes on a trusted device.** Recommendations suggest a separate device (typically the phone) when the computer might be infected. This is a recommendation, not an assumption that everyone has a particular phone.
- **Password-manager neutral.** Say "your password manager". Bitwarden, 1Password and others may appear only as examples or in detection lists.

## Non-negotiable rules
1. **Never ask for, accept, read or store a password.** No password fields, except third-party *API keys* (HIBP), which go to the OS keyring.
2. **Never read secret values from browser stores.** SQL must not select `value`, `encrypted_value`, `password_value` or card number columns. Metadata only (site, cookie name, expiry, username, counts).
3. **Local only.** Bind `127.0.0.1`, keep the token/Host/Origin guard, add no CDN, telemetry or external fonts. The only outbound traffic is email addresses sent to the breach provider.
4. **Personal data never enters the repo.** It lives in the OS user-data dir (`seccon.config.data_dir()`).
5. **Read-only towards the system.** Checks observe and never "fix" anything automatically. Remediation is text for the user.
6. **Cross-platform:** OS- and distro-specific code lives only in `seccon/platforms/` (one module per OS / distro family); checks use `ctx.platform`. A check that can't run returns `status="skipped"` and must never crash.

## Status
- Linux: tested end to end on Ubuntu 24.04 (Debian adapter). The Fedora, openSUSE and Arch adapters in `seccon/platforms/linux/` are untested on real systems.
- Windows: code paths written (Defender, registry, scheduled tasks, Authenticode, firewall, UAC, BitLocker) but **not yet run on real Windows**.
- macOS: the breach and browser checks, plus the ClamAV scan when ClamAV is installed with Homebrew (shared code with Linux, **not yet run on a real Mac**).
