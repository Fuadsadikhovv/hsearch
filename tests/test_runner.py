import sys
import time

from hsearch.core.runner import CommandRunner


def test_success_and_output_file(tmp_path):
    r = CommandRunner()
    out = tmp_path / "out.txt"
    res = r.run([sys.executable, "-c", "print('hello')"], output_file=out)
    assert res.ok and res.stdout.strip() == "hello"
    assert "hello" in out.read_text() and "# command:" in out.read_text()


def test_missing_binary_does_not_raise():
    res = CommandRunner().run(["definitely-not-a-real-tool-xyz", "--help"])
    assert res.not_found and not res.ok


def test_timeout_kills_process_group():
    start = time.monotonic()
    res = CommandRunner().run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)
    assert res.timed_out and not res.ok
    assert time.monotonic() - start < 10


def test_terminate_all_stops_new_commands():
    r = CommandRunner()
    r.terminate_all()
    res = r.run([sys.executable, "-c", "print(1)"])
    assert res.interrupted and res.stdout == ""


def test_no_shell_interpretation():
    res = CommandRunner().run([sys.executable, "-c", "import sys; print(sys.argv[1])", "$(id); echo pwned"])
    assert res.stdout.strip() == "$(id); echo pwned"
