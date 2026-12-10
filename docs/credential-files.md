# Credential files on disk

**Code:** `seccon/checks/secrets_at_rest.py`

Infostealers don't stop at browsers. Their "grabbers" collect well-known files. This check only tests **existence** (`Path.exists()`), never contents, and says what to rotate if the machine was compromised.

| Target | Severity | Why |
|---|---|---|
| `~/.git-credentials`, `~/.netrc`, FileZilla `sitemanager.xml` | high | plaintext passwords/tokens |
| crypto wallets (Electrum, Ethereum keystore, `wallet.dat`, Exodus) | high | direct theft of funds |
| `~/.aws/credentials` | medium | cloud keys |
| Docker, npm, PyPI, gcloud, gh CLI, kube config | low | tokens |
| Telegram `tdata`, Discord `Local Storage`, Steam `loginusers.vdf` | low | session takeover without a password; the advice is the steps to terminate sessions |

Windows variants (`%APPDATA%\Telegram Desktop\tdata`, `%APPDATA%\discord\…`, etc.) are added when `PLATFORM == "windows"`.

## SSH keys without a passphrase
For each file in `~/.ssh` whose first 80 bytes contain `PRIVATE KEY`:
- old PEM keys: an `ENCRYPTED` header means protected;
- otherwise run `ssh-keygen -y -P "" -f <key>`. It derives the public key and succeeds **only if the empty passphrase works**. Exit code 0 means unprotected, which is a **medium** finding with the `ssh-keygen -p` fix. The derived public key is discarded.

On Linux and macOS a `~/.ssh` directory readable by group or others is a **low** finding (`chmod 700`).
