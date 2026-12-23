# How to read this project

Follow this order. Each step lists the code file and the doc that explains its non-obvious parts. Expect about two hours for everything, or 30 minutes for steps 1–4.

## 1. The why (5 min)
- `README.md`: what the console does and what stays local.
- `ai/project-context.md`: design principles and the rules every change must respect.

## 2. The skeleton (20 min)
| Read | Then | Why |
|---|---|---|
| `seccon/models.py` | — | `Finding` and `CheckResult` are the only things checks return. |
| `seccon/checks/__init__.py` | [check-framework.md](check-framework.md) | Registry, `run_check`, how errors are contained. |
| `seccon/storage.py`, `seccon/config.py`, `seccon/keystore.py` | [data-storage-and-locality.md](data-storage-and-locality.md) | Where every piece of data lives, and why none of it is in git. |
| `seccon/util.py` | — | `run()`, `PLATFORM`, time converters, `site_of()`, `suspicious_reasons()`. |
| `seccon/platforms/` (`base.py` first, then `linux/base.py` and one distro module) | [platform-adapters.md](platform-adapters.md) | Everything OS- or distro-specific. Checks only call `ctx.platform`. |
| `seccon/datafiles.py`, then skim `seccon/knowledge/` (`configs/` with a folder per topic, and `schemas/`) | [data-files.md](data-files.md) | Editable knowledge (sites, browsers, indicators, distros) kept out of the code, each file checked by a JSON Schema. |

## 3. The web layer (20 min)
| Read | Then |
|---|---|
| `seccon/__main__.py` | [local-server-security.md](local-server-security.md) |
| `seccon/app.py` (guard, Jobs, routes, `summarize`) | [scoring.md](scoring.md) |
| `seccon/templates/base.html`, `macros.html`, `static/app.js` | [frontend.md](frontend.md) |

## 4. One full check end to end (15 min)
Read `seccon/checks/browser_sessions.py` together with `seccon/browsers.py`, `seccon/sites.py` and one file in `seccon/knowledge/configs/sites/`:
- [browser-profile-discovery.md](browser-profile-discovery.md)
- [session-cookie-detection.md](session-cookie-detection.md)
- [sites-knowledge-base.md](sites-knowledge-base.md)

Then open `templates/browsers.html` to see how `run.data` becomes tables.

## 5. The remaining checks (any order)
| Check module | Doc |
|---|---|
| `checks/breaches.py` | [breach-providers.md](breach-providers.md) |
| `checks/browser_saved.py` | [saved-passwords-and-cards.md](saved-passwords-and-cards.md) |
| `checks/browser_extensions.py` | [extension-risk-rating.md](extension-risk-rating.md) |
| `checks/processes.py` | [infostealer-process-heuristics.md](infostealer-process-heuristics.md) |
| `checks/persistence.py` | [persistence-checks.md](persistence-checks.md) |
| `checks/secrets_at_rest.py` | [credential-files.md](credential-files.md) |
| `checks/malware.py` | [antivirus.md](antivirus.md) |
| `checks/root_audit.py` + `root_audit.sh` | [root-audit.md](root-audit.md) |
| `checks/hardening.py` | [hardening.md](hardening.md) |

## 6. The tracker and the content
- `app.py` `/accounts` routes + `templates/accounts.html`: [accounts-tracker.md](accounts-tracker.md)
- `templates/playbook.html`: static guidance. Read it once to know what users are told.

## 7. Tests and conventions
- `tests/test_parsing.py`: what's covered (pure parsers and heuristics).
- `tests/test_platforms.py`: adapter selection, distro parsers, and checks driven by a fake adapter.
- `tests/test_datafiles.py`: every knowledge file passes its schema (built-in and official validator) and the cross-file rules; typical mistakes give clear messages.
- `ai/conventions.md`, `ai/workflows.md`, `ai/gotchas.md`: before you change anything.
