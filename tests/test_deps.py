from pathlib import Path

from hsearch.core import deps


def test_resolve_tool_prefers_first_available(monkeypatch):
    installed = {"gobuster": "/usr/bin/gobuster", "feroxbuster": "/usr/bin/feroxbuster"}
    monkeypatch.setattr(deps, "which", lambda name: installed.get(name))
    assert deps.resolve_tool("ffuf", "feroxbuster", "gobuster") == "/usr/bin/feroxbuster"
    assert deps.resolve_tool_name("ffuf", "gobuster") == ("gobuster", "/usr/bin/gobuster")
    assert deps.resolve_tool("ffuf") is None
    assert deps.resolve_tool_name("nikto") is None


def test_check_tools_marks_missing(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    status = {s.spec.key: s for s in deps.check_tools()}
    assert status["nmap"].found == "nmap"
    assert status["dirbuster"].found is None
    assert status["nmap"].spec.required


def test_resolve_wordlist(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    b.write_text("admin\n")
    assert deps.resolve_wordlist("x", candidates=[a, b]) == b
    assert deps.resolve_wordlist("x", candidates=[a]) is None
    assert deps.resolve_wordlist("x", override=b) == b
    assert deps.resolve_wordlist("x", override=a, candidates=[b]) is None  # bad override is not silently replaced


def test_wordlist_candidates_cover_categories():
    for kind in ("dir_small", "dir_medium", "dir_large", "vhost"):
        assert deps.WORDLIST_CANDIDATES[kind]
        assert all(isinstance(p, Path) for p in deps.WORDLIST_CANDIDATES[kind])
