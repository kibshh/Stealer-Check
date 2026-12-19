# Workflows

## Setup / run
```bash
python3 -m venv .venv && .venv/bin/pip install -e . pytest
.venv/bin/seccon                 # dashboard; prints a one-time link and opens the browser
.venv/bin/seccon serve --port 8800 --no-browser
.venv/bin/seccon scan            # terminal summary of the quick checks
.venv/bin/python -m pytest -q
```

## Develop without touching real user data
Always set a throwaway data dir when experimenting:
```bash
SECCON_DATA_DIR=/tmp/<scratch>/data .venv/bin/python -c "..."
```

## Add a check
1. Create `seccon/checks/<name>.py` with `@register("<id>", ...)` (see `ai/conventions.md`).
2. Import it in the `from . import ...` line at the bottom of `seccon/checks/__init__.py`. The import order is the display order.
3. Add `{% call(run) m.check_card('<id>', '/page') %}` to the right template, plus any tables built from `run.data`.
4. If it's quick, add the id to the page's "run all" button list (e.g. in `device.html`).
5. Put the parsing/heuristics in pure functions and test them in `tests/`.
6. Write `docs/<mechanism>.md` and link it from `docs/READING_ORDER.md`.

## Support another OS or Linux distribution
1. New distro family: add `seccon/platforms/linux/<family>.py` (a `LinuxPlatform` subclass with `ids`, `install_prefix`, `upgrade_command` and the overrides it needs) and list it in `DISTROS` in `platforms/linux/__init__.py`.
2. New capability a check needs: add a method with an "unknown" default to `platforms/base.py:Platform`, implement it per adapter, then call `ctx.platform.<method>()` from the check.
3. Test parsers with sample command output and the selection in `tests/test_platforms.py`. Checks can be tested with a fake `Platform` subclass.
Details: `docs/platform-adapters.md`.

## Add or correct a site (security steps, session cookies)
Edit `SITES` in `seccon/sites.py`. Keys are registrable domains (`util.site_of`). `session_cookies` must be **names** of login cookies only. Menu paths drift over time, so keep them generic enough to survive that.

## Verify the UI
Test client (no real server needed):
```python
from fastapi.testclient import TestClient
from seccon.app import create_app
c = TestClient(create_app("tok"), base_url="http://127.0.0.1:8765")
c.cookies.set("seccon_session", "tok"); c.get("/device")
```
Screenshot: run a server with a fixed token, then
`google-chrome --headless=new --user-data-dir=/tmp/<scratch>/chrome --window-size=1300,1500 --screenshot=out.png "http://127.0.0.1:PORT/auth?t=TOKEN&next=/accounts"`.
Always use a throwaway `--user-data-dir` so the real Chrome profile is never touched.
