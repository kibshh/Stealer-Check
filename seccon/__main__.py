"""Start the console:   python -m seccon            (opens the dashboard)
Headless scan:        python -m seccon scan       (quick checks, prints a summary)
"""
from __future__ import annotations

import argparse
import secrets
import sys
import threading
import webbrowser


DEFAULT_PORT = 8765


def _port_free(port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_port(requested: int | None) -> int:
    """An explicitly requested port must be free. Otherwise use the first free
    port from DEFAULT_PORT upwards (another local app may already use 8765)."""
    if requested is not None:
        if not _port_free(requested):
            sys.exit(f"Port {requested} is already in use. Pick another with --port, or omit --port to choose automatically.")
        return requested
    for port in range(DEFAULT_PORT, DEFAULT_PORT + 50):
        if _port_free(port):
            return port
    sys.exit(f"No free port between {DEFAULT_PORT} and {DEFAULT_PORT + 49}. Use --port.")


def serve(requested_port: int | None, open_browser: bool) -> None:
    import uvicorn

    from .app import create_app

    port = pick_port(requested_port)
    token = secrets.token_urlsafe(32)
    app = create_app(token)
    url = f"http://127.0.0.1:{port}/auth?t={token}"
    print("\n  Cooked Raccoon is running (local only). Is your security cooked?")
    print(f"  Open: {url}\n  Stop: Ctrl+C\n", flush=True)
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


def scan(include_slow: bool) -> int:
    from .checks import REGISTRY, Context, run_check
    from .config import Config, data_dir
    from .storage import Store

    ctx = Context(Config(), Store(data_dir() / "seccon.db"), data_dir())
    worst = 0
    order = ["info", "low", "medium", "high", "critical"]
    for check in REGISTRY.values():
        if not check.supported or (not check.quick and not include_slow) or check.id == "root_audit":
            continue
        print(f"→ {check.name} ...", flush=True)
        res = run_check(check.id, ctx)
        if res.message:
            print(f"   {res.status}: {res.message}")
        for f in sorted(res.findings, key=lambda f: -order.index(f.severity)):
            if f.severity != "info":
                print(f"   [{f.severity.upper():8s}] {f.title}")
            worst = max(worst, order.index(f.severity))
    print("\nOpen the dashboard (python -m seccon) for details and step-by-step fixes.")
    return 2 if worst >= order.index("high") else 0


def main() -> None:
    p = argparse.ArgumentParser(prog="seccon", description="Personal security console (runs locally).")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve", help="start the web dashboard (default)")
    s.add_argument("--port", type=int, default=None, help=f"default: first free port from {DEFAULT_PORT}")
    s.add_argument("--no-browser", action="store_true")
    sc = sub.add_parser("scan", help="run checks in the terminal")
    sc.add_argument("--full", action="store_true", help="also run the full antivirus scan")
    args = p.parse_args()
    if args.cmd == "scan":
        sys.exit(scan(args.full))
    serve(getattr(args, "port", None), not getattr(args, "no_browser", False))


if __name__ == "__main__":
    main()
