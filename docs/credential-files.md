# Credential files on disk

**Code:** `seccon/checks/secrets_at_rest.py`; app-data paths from `Platform.app_credential_paths()` in `seccon/platforms/`

Infostealers don't stop at browsers. Their "grabbers" collect well-known files. This check only tests **existence** (`Path.exists()`), never contents, and says what to rotate if the machine was compromised.

| Target | Severity | Why |
|---|---|---|
| `~/.git-credentials`, `~/.netrc`, FileZilla `sitemanager.xml` | high | plaintext passwords/tokens |
| crypto wallets (Electrum, Ethereum keystore, `wallet.dat`, Exodus) | high | direct theft of funds |
| `~/.aws/credentials` | medium | cloud keys |
| Docker, npm, PyPI, gcloud, gh CLI, kube config | low | tokens |
| Telegram `tdata`, Discord `Local Storage`, Steam `loginusers.vdf` | low | session takeover without a password; the advice is the steps to terminate sessions |

Home-folder dotfiles (`HOME_TARGETS`) are checked on every OS. App data whose folder differs per OS (Telegram, Discord, FileZilla, Exodus, Electrum, Steam) comes from the adapter: `~/.local/share` and `~/.config` on Linux, `%APPDATA%` on Windows. Severity and advice for those stay in the check (`APP_TARGETS`), keyed by label.

## SSH keys without a passphrase
For each file in `~/.ssh` whose first 80 bytes contain `PRIVATE KEY`:
- old PEM keys: an `ENCRYPTED` header means protected;
- otherwise run `ssh-keygen -y -P "" -f <key>`. It derives the public key and succeeds **only if the empty passphrase works**. Exit code 0 means unprotected, which is a **medium** finding with the `ssh-keygen -p` fix. The derived public key is discarded.

On Linux and macOS a `~/.ssh` directory readable by group or others is a **low** finding (`chmod 700`).
