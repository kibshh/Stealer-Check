"""Check registry. Each check is a function (ctx) -> CheckResult."""
from __future__ import annotations

import traceback
from dataclasses import dataclass, field
from typing import Callable

from ..models import CheckResult
from ..platforms import Platform
from ..platforms import current as current_platform
from ..storage import now_iso
from ..util import PLATFORM


@dataclass
class Context:
    config: object
    store: object
    data_dir: object
    # OS/distro adapter; checks use it for everything platform-specific (see seccon/platforms)
    platform: Platform = field(default_factory=current_platform)


@dataclass
class Check:
    id: str
    name: str
    category: str  # identity | browsers | device
    description: str
    func: Callable[[Context], CheckResult]
    platforms: set = field(default_factory=lambda: {"linux", "windows", "macos"})
    quick: bool = True        # part of "Run all quick checks"
    network: bool = False     # sends data over the internet
    long: bool = False        # may take many minutes

    @property
    def supported(self) -> bool:
        return PLATFORM in self.platforms


REGISTRY: dict[str, Check] = {}


def register(id: str, name: str, category: str, description: str, **kw):
    def deco(func):
        REGISTRY[id] = Check(id=id, name=name, category=category, description=description, func=func, **kw)
        return func

    return deco


def run_check(check_id: str, ctx: Context) -> CheckResult:
    check = REGISTRY[check_id]
    started = now_iso()
    if not check.supported:
        result = CheckResult(status="skipped", message=f"Not available on {PLATFORM}.")
    else:
        try:
            result = check.func(ctx)
        except Exception as exc:  # never let one check break the console
            result = CheckResult(
                status="error",
                message=f"{exc.__class__.__name__}: {exc}",
                data={"traceback": traceback.format_exc(limit=6)},
            )
    ctx.store.save_run(check_id, started, result)
    return result


# import modules so they register themselves (order = display order)
from . import breaches, browser_extensions, browser_sessions, browser_saved, processes, persistence, secrets_at_rest, malware, root_audit, hardening  # noqa: E402,F401
