# Workflows

## Setup / run
```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[test]"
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
1. New distro family: add `seccon/knowledge/configs/linux/<family>.toml` (copy one), then `seccon/platforms/linux/<family>.py` (a `LinuxPlatform` subclass with `data_key = "<family>"` and the overrides that need code, such as `pending_updates` and `unowned`), and list it in `DISTROS` in `platforms/linux/__init__.py`. A derivative that lacks `ID_LIKE` only needs its ID added to `ids` in its family's file.
2. New capability a check needs: add a method with an "unknown" default to `platforms/base.py:Platform`, implement it per adapter, then call `ctx.platform.<method>()` from the check.
3. Test parsers with sample command output and the selection in `tests/test_platforms.py`. Checks can be tested with a fake `Platform` subclass.
Details: `docs/platform-adapters.md`.

## Add or correct a site (security steps, session cookies)
Edit the category's file in `seccon/knowledge/configs/sites/` (one `[[site]]` block per site; field help at the top of the file; a new category is a new file). `domain` must be a registrable domain (`util.site_of`; a test checks it). `session_cookies` must be **names** of login cookies only. Menu paths drift over time, so keep them generic enough to survive that. Then run `.venv/bin/python -m pytest -q tests/test_datafiles.py`.

## Update other knowledge (browsers, extensions, credential files, indicators, distros)
Edit the matching file in `seccon/knowledge/configs/<topic>/` (see the table in `CONTRIBUTING.md`) and run `tests/test_datafiles.py`. How loading and checking work: `docs/data-files.md`.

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
