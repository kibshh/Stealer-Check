# Local server security

**Code:** `seccon/__main__.py` (`serve`) and the `guard` middleware in `seccon/app.py`

A dashboard that can list your sessions and start scans must not be reachable by other people, other users on the machine, or malicious websites open in your browser. The protections are layered:

## 1. Loopback bind
`uvicorn.run(host="127.0.0.1")`. The server is not reachable from the network.

Port: `pick_port()` in `__main__.py` uses the first free port from 8765 upwards, because other local apps may already hold 8765. The free check happens **before** the link is printed or the browser opened. An explicit `--port` that is busy exits with a message instead of falling back.

## 2. Host header allow-list (DNS rebinding)
A malicious site could point its own domain at 127.0.0.1 and make the browser treat the console as "same origin" with that site. The middleware rejects any `Host` other than `127.0.0.1` or `localhost` with HTTP 400.

## 3. Per-launch secret token
- `serve()` generates `secrets.token_urlsafe(32)` and prints and opens `http://127.0.0.1:PORT/auth?t=TOKEN`.
- `/auth` compares the token with `hmac.compare_digest`, sets the cookie `seccon_session=TOKEN` (`HttpOnly`, `SameSite=Strict`, path `/`), and redirects to `next` (local paths only, so `//evil` is rejected).
- Every other request without the cookie gets the "Locked" page (401). That includes `/static` and `/api/jobs`.
- Restarting the console invalidates old links and cookies.

This stops other local users (they can reach the port but don't know the token) and websites (they can't read or set the cookie).

## 4. Cross-site POST protection
`SameSite=Strict` already stops browsers from sending the cookie on cross-site requests. As a second layer, POSTs with an `Origin` header whose host isn't allowed get a 403.

## 5. Response headers
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'` (no inline code, no third-party resources, can't be framed)
- `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` (no referrer to other sites; **not** `no-referrer`, which makes browsers send `Origin: null` on the console's own form POSTs, and step 4 then blocks them), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` (so scan results aren't written to the browser disk cache)

## 6. Output encoding
Jinja autoescaping is on for every template, and scan data (file names, cookie names, breach descriptions) is never marked `|safe`. HIBP breach descriptions contain HTML, which is stripped to text in `breaches._strip_html`.

## 7. Redirect safety
The `back()` helper and `/auth?next=` accept only paths that start with `/` and not `//`, so they can't be used as open redirects.

## Limits
Malware already running as your user can read the data directory and the token from process memory. The console protects against outsiders. It does not protect against an attacker who already controls your account. That's the job of the checks themselves.
