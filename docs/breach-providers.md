# Breach providers: HIBP with automatic free fallback

**Code:** `seccon/checks/breaches.py`, `seccon/keystore.py`

## Choosing the provider (every run)
```
key = keystore.get_hibp_key()
if key: GET https://haveibeenpwned.com/api/v3/subscription/status  (header hibp-api-key)
   200 + SubscribedUntil in the future → provider = HIBP
   200 + SubscribedUntil in the past   → fallback (expired)
   401/403                             → fallback (cancelled or key regenerated)
   network error                       → fallback
no key → provider = XposedOrNot
```
When a key is present but unusable, a **low** finding says why and suggests removing or replacing it. That's how "the app knows whether I'm subscribed": HIBP itself answers, and nothing is tracked locally.

`subscription_info()` performs the same status call for the Identity and Settings pages. `app.py` caches it for 10 minutes so page views don't hammer the API.

## HIBP lookups
- `GET /breachedaccount/{email}?truncateResponse=false&includeUnverified=true`. **404 means no breaches**, not an error.
- **Stealer logs:** if `subscription.IncludesStealerLogs` is true, the check also calls `GET /stealerlogsbyemail/{email}`, which returns the website domains where this email appeared in infostealer logs. Each domain becomes a **critical** finding and a tracker entry with source `stealer-log`. This is the most relevant data when sessions or passwords were stolen by malware.
- Rate limit: the delay between calls is `60 / Rpm + 0.2 s`, with `Rpm` taken from the subscription status. HTTP 429 is retried after `Retry-After`.
- A required `user-agent` is sent: `seccon-personal-security-console`. No personal data goes in headers.
- `config["hibp_checked_at"][email]` is set after a successful HIBP lookup.

## XposedOrNot (free)
- `GET https://api.xposedornot.com/v1/breach-analytics?email=…` → `ExposedBreaches.breaches_details[]` with `breach`, `domain`, `xposed_date` (year), `xposed_data` (`;`-separated), `password_risk`, `verified`. `ExposedBreaches: null` means none.
- 1.2 s pause between emails; 429 is retried with backoff.

Both providers are normalised to `{name, domain, date, data[], description, verified, stealer_log, source}`.

## Severity
| Condition | Severity |
|---|---|
| stealer-log breach | high (domain hits from the stealer endpoint: critical) |
| passwords leaked, breach in the last 3 years | high |
| passwords leaked, older | medium |
| no passwords | low, grouped into **one** finding per email |

Every breach with a domain is added to the tracker as `breach` for that email. High and medium findings include the account steps from `steps_for(site_of(domain))`.

## "You can cancel now"
When the provider is HIBP and every configured email has a `hibp_checked_at` entry, an **info** finding says the audit is complete, shows the paid-until date, and explains that the console falls back to the free provider by itself once the key stops working. It also points to the free HIBP *Notify Me* service for ongoing alerts.
