from hsearch.core.nmap_parser import (
    base_domain,
    harvest_names,
    hostnames_from_ssl_cert,
    parse_nmap_xml,
    parse_open_ports_from_text,
    parse_open_ports_from_xml,
)


def test_parse_host_and_ports(nmap_xml_path):
    hosts = parse_nmap_xml(nmap_xml_path)
    assert len(hosts) == 1
    host = hosts[0]
    assert host.address == "10.10.11.42"
    assert host.hostnames == ["dc01.corp.htb"]
    assert host.open_ports == [21, 22, 80, 389, 445, 8443]  # 9999 is closed
    assert host.os_matches and host.os_matches[0].startswith("Linux 5.0")


def test_service_details(nmap_xml_path):
    svcs = {s.port: s for s in parse_nmap_xml(nmap_xml_path)[0].services}
    assert svcs[22].product == "OpenSSH"
    assert svcs[22].version.startswith("8.9p1")
    assert svcs[21].cpes == ["cpe:/a:vsftpd:vsftpd:3.0.3"]
    assert "Anonymous FTP login allowed" in svcs[21].scripts["ftp-anon"]
    assert svcs[80].is_http and svcs[80].scheme == "http"
    assert svcs[8443].is_http and svcs[8443].is_ssl and svcs[8443].scheme == "https"
    assert not svcs[445].is_http
    assert svcs[8443].banner == "Apache httpd 2.4.49"


def test_open_ports_helpers(nmap_xml_path):
    assert parse_open_ports_from_xml(nmap_xml_path) == [21, 22, 80, 389, 445, 8443]
    text = "22/tcp open  ssh\n80/tcp   open http\n443/tcp closed https\n"
    assert parse_open_ports_from_text(text) == [22, 80]


def test_bad_input_returns_empty(tmp_path):
    assert parse_nmap_xml(tmp_path / "missing.xml") == []
    broken = tmp_path / "broken.xml"
    broken.write_text("<nmaprun><host>")
    assert parse_nmap_xml(broken) == []
    assert parse_nmap_xml("<nmaprun></nmaprun>") == []


def test_ssl_cert_names():
    out = "Subject: commonName=portal.corp.htb\nSubject Alternative Name: DNS:portal.corp.htb, DNS:*.dev.corp.htb"
    assert hostnames_from_ssl_cert(out) == ["portal.corp.htb", "dev.corp.htb"]


def test_harvest_names(nmap_xml_path):
    names = harvest_names(parse_nmap_xml(nmap_xml_path))
    assert "corp.htb" in names["domains"]      # from AD LDAP banner (trailing '0.' stripped)
    assert "soccer.htb" in names["domains"]    # from http-title redirect
    assert {"soccer.htb", "portal.corp.htb", "dev.corp.htb", "dc01.corp.htb"} <= set(names["hostnames"])


def test_base_domain():
    assert base_domain("dc01.corp.htb") == "corp.htb"
    assert base_domain("box.htb") == "box.htb"
