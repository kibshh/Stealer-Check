from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# points subtracted from the 100-point score per finding
SEVERITY_COST = {"critical": 30, "high": 10, "medium": 4, "low": 1, "info": 0}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    # what to do; for anything involving passwords/sessions this is written as
    # instructions to follow in the site's own app or website, never something entered here
    recommendation: str = ""
    link: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    status: str = "ok"  # ok | skipped | error
    message: str = ""
    findings: list[Finding] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def add(self, severity: str, title: str, detail: str = "", recommendation: str = "", link: str = "") -> None:
        self.findings.append(Finding(severity, title, detail, recommendation, link))
