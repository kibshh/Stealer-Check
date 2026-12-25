"""ClamAV scan shared by Linux and macOS (seccon/platforms/clamav.py): reading clamscan /
clamdscan -i output, the time-limit report, and picking the daemon when it answers. Fake
clamscan / clamdscan scripts are used; the real ones are never run here."""
import sys
from types import SimpleNamespace

import pytest

from seccon.platforms import clamav
from seccon.platforms.clamav import ClamOutput, terminal_command, timeout_report, without_nested
from seccon.util import run_lines


def test_without_nested_scans_each_folder_once():
    assert without_nested(["/home/u", "/home/u/Downloads", "/tmp/", "/tmp", "/home/user2"]) == \
        ["/tmp", "/home/u", "/home/user2"]


def test_output_reads_detections_errors_and_summary():
    out = ClamOutput()
    for line in ["/h/Downloads/x.sh: Unix.Trojan.Agent-1 FOUND",
                 "/h/c/locked.txt: Failed to open file",                 # error line: not a detection
                 "/h/Downloads/z.exe: PUA.Win.Tool.X FOUND",
                 "", "----------- SCAN SUMMARY -----------",
                 "Known viruses: 9000", "Scanned files: 6", "Infected files: 2", "Time: 7.2 sec (0 m 7 s)"]:
        out.feed(line)
    assert [(i["file"], i["signature"], i["pua"]) for i in out.infected] == [
        ("/h/Downloads/x.sh", "Unix.Trojan.Agent-1", False), ("/h/Downloads/z.exe", "PUA.Win.Tool.X", True)]
    assert out.last_error == "/h/c/locked.txt: Failed to open file"
    assert out.summary == {"Infected files": "2", "Time": "7.2 sec (0 m 7 s)"}   # only what both scanners print


def test_output_reads_file_names_with_line_breaks():
    """ClamAV prints a name containing a line break over two (or more) lines."""
    out = ClamOutput()
    for line in ["/h/c/odd", "name.txt: Eicar-Test-Signature FOUND",
                 "/h/a/b", "c", "d.sh: Unix.Trojan.X FOUND",
                 "/h/a/x.sh: Unix.Trojan.Y FOUND"]:
        out.feed(line)
    assert [i["file"] for i in out.infected] == ["/h/c/odd\nname.txt", "/h/a/b\nc\nd.sh", "/h/a/x.sh"]


def test_timeout_report_gives_the_same_scan_as_a_terminal_command():
    assert terminal_command(False, ["/home/u", "/tmp/my dir"]) == "clamscan -r -i /home/u '/tmp/my dir'"
    assert terminal_command(True, ["/home/u"]) == "clamdscan --fdpass --multiscan -i /home/u"
    issue = timeout_report(terminal_command(False, ["/home/u"]), 24 * 3600)
    assert "within 24 h" in issue.detail
    assert issue.recommendation.endswith("clamscan -r -i /home/u")


def test_run_lines_keeps_partial_output_on_timeout():
    lines = []
    script = "import sys, time\nprint('one'); print('two'); sys.stdout.flush(); time.sleep(30)"
    rc, err = run_lines([sys.executable, "-c", script], 1, lines.append)
    assert rc == -2 and "timed out" in err
    assert lines == ["one", "two"]
    assert run_lines(["definitely-not-a-program-xyz"], 1, lines.append)[0] == -1
    rc, _ = run_lines([sys.executable, "-c", "print('done')"], 10, lines.append)
    assert rc == 0 and lines[-1] == "done"


# ---- end to end with fake scanners -------------------------------------------------------------

def _fake(path, body: str):
    path.write_text(f"#!{sys.executable}\nimport sys, time\n" + body)
    path.chmod(0o755)
    return str(path)


def _home(tmp_path):
    home = tmp_path / "home"
    for d in ("Documents", "Downloads", "Pictures"):
        (home / d).mkdir(parents=True)
    return home


def _setup(monkeypatch, home, tools: dict[str, str]):
    monkeypatch.setattr(clamav, "which", lambda name: tools.get(name))
    monkeypatch.setattr("seccon.platforms.base.HOME", home)                    # "~" in data-file paths
    monkeypatch.setattr(clamav.ClamAVScanner, "_clam_db_age_days", lambda self: 0.5)
    monkeypatch.setattr(clamav.ClamAVScanner, "_clam_conf",
                        lambda self: {"full_scan": ["~"], "quick_scan": ["~/Downloads"]})


def _platform(adapter):
    from seccon.platforms.linux import DebianPlatform
    from seccon.platforms.macos import MacOSPlatform
    return DebianPlatform({}) if adapter == "linux" else MacOSPlatform()


def _ctx(adapter="linux"):
    return SimpleNamespace(platform=_platform(adapter), config={}, store=None, data_dir=None)


def _titles(res):
    return {(f.severity, f.title) for f in res.findings}


@pytest.mark.parametrize("adapter", ["linux", "macos"])
def test_clamscan_timeout_end_to_end(tmp_path, monkeypatch, adapter):
    """A fake clamscan that prints a detection (with a line break in the name) and hangs: the check
    reports the detection plus a 'stopped at the time limit' finding, instead of an error."""
    from seccon.checks import malware
    home = _home(tmp_path)
    fake = _fake(tmp_path / "clamscan",
                 f"print('{home}/Downloads/odd\\nname.sh: Unix.Trojan.X FOUND')\n"
                 "sys.stdout.flush(); time.sleep(30)\n")
    _setup(monkeypatch, home, {"clamscan": fake})
    monkeypatch.setattr(clamav, "CLAM_FULL_TIMEOUT", 1)
    res = malware.full(_ctx(adapter))
    titles = _titles(res)
    assert res.status == "ok"
    assert ("critical", "Malware found: odd\nname.sh") in titles
    assert ("medium", "Antivirus scan stopped at the time limit before finishing") in titles
    assert res.data["engine"] == "clamscan"
    stopped = next(f for f in res.findings if f.title.startswith("Antivirus scan stopped"))
    assert stopped.recommendation.endswith(f"clamscan -r -i {home}")


@pytest.mark.parametrize("adapter", ["linux", "macos"])
def test_daemon_is_used_when_it_answers(tmp_path, monkeypatch, adapter):
    from seccon.checks import malware
    home = _home(tmp_path)
    args = tmp_path / "args.txt"
    daemon = _fake(tmp_path / "clamdscan",
                   "if '--ping' in sys.argv: print('PONG'); sys.exit(0)\n"
                   f"open({str(args)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
                   f"print('{home}/Downloads/x.sh: Unix.Trojan.X FOUND')\n"
                   "print(); print('Infected files: 1'); print('Time: 3.2 sec (0 m 3 s)')\n"
                   "sys.exit(1)\n")
    _setup(monkeypatch, home, {"clamscan": "/nonexistent/clamscan", "clamdscan": daemon})
    res = malware.full(_ctx(adapter))
    assert ("critical", "Malware found: x.sh") in _titles(res)
    assert res.data["engine"] == "clamd"
    assert res.data["summary"] == {"Infected files": "1", "Time": "3.2 sec (0 m 3 s)"}
    assert args.read_text() == f"-i --fdpass --multiscan {home}"


def test_daemon_not_answering_falls_back_to_clamscan(tmp_path, monkeypatch):
    from seccon.checks import malware
    home = _home(tmp_path)
    daemon = _fake(tmp_path / "clamdscan", "sys.exit(2)\n")
    scan = _fake(tmp_path / "clamscan", "print(); print('Scanned files: 7'); print('Time: 1.0 sec (0 m 1 s)')\n")
    _setup(monkeypatch, home, {"clamscan": scan, "clamdscan": daemon})
    res = malware.full(_ctx())
    assert res.data["engine"] == "clamscan"
    clean = next(f for f in res.findings if f.title == "No malware found")
    assert clean.detail == f"Scanned {home}."
    assert res.data["summary"] == {"Time": "1.0 sec (0 m 1 s)"}


@pytest.mark.parametrize("adapter, expect", [
    ("debian", '<code class="cmd">sudo apt install clamav-daemon clamdscan</code>'),   # configs/linux/debian.toml
    ("macos", '<code class="cmd">freshclam</code>'),
    ("windows", None),                                           # Defender: no daemon note
])
def test_full_scan_card_shows_daemon_note_until_the_daemon_is_used(tmp_path, monkeypatch, adapter, expect):
    import time as _time
    from fastapi.testclient import TestClient
    from seccon import app as app_module
    from seccon.models import CheckResult
    from seccon.platforms.linux import DebianPlatform
    from seccon.platforms.macos import MacOSPlatform
    from seccon.platforms.windows import WindowsPlatform
    from seccon.storage import Store
    plat = {"debian": lambda: DebianPlatform({}), "macos": MacOSPlatform, "windows": WindowsPlatform}[adapter]()
    monkeypatch.setenv("SECCON_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(app_module, "current_platform", lambda: plat)

    def page():
        c = TestClient(app_module.create_app("tok"), base_url="http://127.0.0.1:8765")
        c.cookies.set("seccon_session", "tok")
        return c.get("/device").text

    html = page()
    if expect is None:
        assert "ClamAV daemon makes it" not in html
        return
    assert "ClamAV daemon makes it about 5× faster" in html and expect in html
    assert '<code class="cmd">clamdscan --ping 1</code>' in html                # each command on its own line
    if adapter == "debian":
        assert '<code class="cmd">sudo systemctl enable --now clamav-freshclam</code>' in html
    done = CheckResult()
    done.data = {"engine": "clamd", "summary": {"Time": "3 sec"}}
    Store(tmp_path / "seccon.db").save_run("malware_full", str(_time.time()), done)
    assert "ClamAV daemon makes it" not in page()                # set up: the note goes away


def test_found_but_not_understood_is_still_reported(tmp_path, monkeypatch):
    """Exit code 1 means ClamAV found something: never show 'No malware found' then."""
    from seccon.checks import malware
    home = _home(tmp_path)
    _setup(monkeypatch, home, {"clamscan": _fake(tmp_path / "clamscan", "print('garbled'); sys.exit(1)\n")})
    res = malware.quick(_ctx())
    assert "critical" in {s for s, _ in _titles(res)}
    assert not any(t == "No malware found" for _, t in _titles(res))


def test_missing_clamav_gives_install_advice(monkeypatch):
    from seccon.platforms.linux import DebianPlatform, LinuxPlatform
    from seccon.platforms.macos import MacOSPlatform
    monkeypatch.setattr(clamav, "which", lambda name: None)
    rep = DebianPlatform({}).antivirus_scan(False, [])
    assert rep.status == "skipped" and "sudo apt install clamav" in rep.issues[0].recommendation
    rep = MacOSPlatform().antivirus_scan(False, [])
    assert rep.status == "skipped" and "brew install clamav" in rep.issues[0].recommendation
    generic = LinuxPlatform({}).clamd_setup_steps()                              # unknown distribution
    assert "clamav-daemon or clamd" in generic[0]["text"] and generic[1]["command"] == "sudo freshclam"
