# Check framework

**Code:** `seccon/checks/__init__.py`, `seccon/models.py`, `Jobs` in `seccon/app.py`

## Registration
Each check module decorates one function:
```python
@register("hardening", "System hardening", "device", "description…",
          platforms={"linux", "windows"}, quick=True, network=False, long=False)
def check(ctx) -> CheckResult: ...
```
`register` stores a `Check` dataclass in the module-level `REGISTRY` dict. **Insertion order = display order.** The check modules are imported at the bottom of `checks/__init__.py` (after `register` exists) so they register themselves on import.

Flags:
- `platforms`: `Check.supported` compares this with `util.PLATFORM`. Unsupported checks are hidden from "run all" and save a `skipped` run if called.
- `quick`: included in "Run all quick checks" and `seccon scan`. `malware_full` and `root_audit` set `quick=False`.
- `network`: shows the "uses internet" tag on the card (breaches only).
- `long`: shows the "slow" tag.

## Context
`Context(config, store, data_dir)` is shared by all threads. `Config` and `Store` each take their own `threading.Lock`, so checks can call them concurrently.

## run_check
1. Records `started_at`.
2. If unsupported, returns `CheckResult(status="skipped")`.
3. Calls the function inside `try/except Exception`. A crash becomes `status="error"`, with `message="ExcType: msg"` and the shortened traceback in `data["traceback"]`.
4. **Always** saves the run, so even errors appear on the card.

## Results
`CheckResult.status`: `ok` | `skipped` | `error`. A skipped result can still carry findings (e.g. "ClamAV not installed, here's the command") and those count in the score. `data` is free-form JSON for the templates.

## Background execution (Jobs)
- A `ThreadPoolExecutor(max_workers=4)`. `running` maps check id → start time.
- `start()` ignores ids that are already running, unknown or unsupported, so double-clicks are harmless.
- `finished` is a monotonically increasing counter. The frontend reloads when it changes (see [frontend.md](frontend.md)).
- Jobs live only in memory. A server restart forgets running jobs, but their threads die with the process anyway.
