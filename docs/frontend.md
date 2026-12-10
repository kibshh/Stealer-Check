# Frontend: templates, macros, JS

**Code:** `seccon/templates/*.html`, `seccon/static/app.js`, `seccon/static/style.css`

## Rendering
`render()` in `app.py` passes every page `latest` (latest run per check, findings sorted by severity), `checks` (REGISTRY), `jobs`, `running_ids`, `platform`, `version` and `msg` (flash text from the `?msg=` query, autoescaped). Starlette ≥ 1.0 requires the `TemplateResponse(request, name, context)` signature.

## The check card pattern
`macros.html` defines `check_card(cid, next)`. It renders the header, the last-run status, the Run button and the findings list, and then, **only if the check has run**, the caller block with the run:
```jinja
{% import "macros.html" as m with context %}
{% call(run) m.check_card('processes', '/device') %}
  {{ run.data.connections|length }} connections …
{% endcall %}
```
`with context` is required so the macros can see `latest`, `checks` and `running_ids`. Inside the macro, `caller is defined` tells a call-block apart from a plain call.

`run_button(ids, label, next, primary)` posts to `/scan` with a comma-joined `check` value. `next` is where the server redirects afterwards.

## No inline JS or CSS (CSP)
The CSP forbids inline scripts, `on*=` attributes and `style=""`. So:
- progress bar widths come from `data-pct` and are set in `app.js`,
- all behaviour is attached in `app.js` with `querySelectorAll`.

## app.js
1. **Job polling.** `body[data-running]` is rendered from `jobs.running`. When it's > 0, the script polls `/api/jobs` every 2 s, shows names and elapsed time in the sticky bar, and reloads when `finished` changes. It doesn't reload while a tracker form has a save in flight (`form.dirty`).
2. **Tracker autosave.** For `form.autosave`, a `change` event sends `fetch POST` with `FormData` and the header `X-Requested-With: fetch`. The server answers JSON instead of redirecting. Notes are debounced (700 ms). Each checkbox is preceded by a hidden input with the same name and value `0`, so unchecked boxes are sent too; the server uses the last value.
3. **Scan buttons** are disabled and show "Starting…" when submitted.

## Styling
Plain CSS variables with a dark-mode override through `prefers-color-scheme`. Severity colours use the `sev-<level>` (badge) and `sev-border-<level>` (finding stripe) classes. Below 800px the sidebar becomes a top bar. There are no external fonts or libraries.
