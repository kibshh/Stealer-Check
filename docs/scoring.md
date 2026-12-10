# Score and "Do these first"

**Code:** `summarize()` in `seccon/app.py`, `SEVERITY_COST` in `seccon/models.py`

## Score (0–100)
```
cost per finding: critical 30, high 10, medium 4, low 1, info 0
per check: penalty = min(sum of its finding costs, 35)
score = max(0, 100 - sum of per-check penalties)
```
- Only the **latest run** of each supported check counts. Checks that never ran add nothing, and the score shows "–" until at least one check has run.
- The cap of 35 per check stops one noisy check (e.g. 300 breaches for an old address) from hiding everything else. A single critical finding still costs 30.
- Grades: ≥85 "Good", ≥60 "Needs attention", otherwise "At risk".

The score is a motivation tool, not a measurement. It goes up when you fix things and run the check again.

## Category tiles
Per category (`identity`, `browsers`, `device`): counts by severity, checks run versus available, and the time of the newest run.

## "Do these first"
All findings sorted by severity (critical first) and filtered to critical, high and medium. A maximum of **4 per check** are kept, then the first 15 are shown. The "+ N more" counter is the number of serious findings that were left out. Each entry links to `<page>#<check_id>`; the check card's `id` is the anchor.
