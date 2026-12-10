import pytest

from hsearch.core.target import TargetError, parse_target, validate_domain


def test_ip():
    t = parse_target("10.10.11.42")
    assert t.ip == "10.10.11.42" and t.is_ip and t.domain is None and t.port is None


def test_url_with_port():
    t = parse_target("https://Box.HTB:8443/app", resolve=False)
    assert t.host == "box.htb" and t.scheme == "https" and t.port == 8443 and t.path == "/app"
    assert t.domain == "box.htb" and t.slug == "box.htb"


def test_url_default_port_and_host_port():
    assert parse_target("http://10.10.10.5", resolve=False).port == 80
    t = parse_target("10.10.10.5:8080".replace("10.10.10.5", "box.htb"), resolve=False)
    assert t.host == "box.htb" and t.port == 8080


@pytest.mark.parametrize("bad", ["", "ftp://x.htb", "bad host", "x;rm -rf /", "$(id)", "http://"])
def test_invalid(bad):
    with pytest.raises(TargetError):
        parse_target(bad, resolve=False)


def test_validate_domain():
    assert validate_domain("Corp.HTB.") == "corp.htb"
    for bad in ("10.10.10.10", "-x.htb", "a b", "x;id"):
        with pytest.raises(TargetError):
            validate_domain(bad)
