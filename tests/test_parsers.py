"""Output parsers for external tools."""

from hsearch.modules.dns import parse_axfr
from hsearch.modules.exploit_hints import build_query, parse_searchsploit_json
from hsearch.modules.ldap_ad import dn_to_domain, parse_rootdse
from hsearch.modules.smb import parse_nxc_shares, parse_smbclient_shares
from hsearch.modules.web import build_url, html_comments, parse_gobuster_dir, parse_whatweb
from hsearch.core.nmap_parser import Service


def test_whatweb():
    out = ("http://10.10.11.194 [301 Moved Permanently] Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux]"
           "[nginx/1.18.0 (Ubuntu)], IP[10.10.11.194], RedirectLocation[http://soccer.htb/], nginx[1.18.0]\n"
           "http://soccer.htb/ [200 OK] Bootstrap[4.1.1], HTML5, Title[Soccer - Index], WordPress[6.1]")
    res = dict((n, v) for n, v in parse_whatweb(out))
    assert res["nginx"] == ["1.18.0"]
    assert res["RedirectLocation"] == ["http://soccer.htb/"]
    assert res["HTTPServer"] == ["Ubuntu Linux", "nginx/1.18.0 (Ubuntu)"]
    assert res["WordPress"] == ["6.1"] and "HTML5" in res


def test_gobuster_dir():
    out = ("/admin                (Status: 301) [Size: 312] [--> http://10.10.10.5/admin/]\n"
           "/index.php            (Status: 200) [Size: 1024]\n"
           "garbage line\n")
    paths = parse_gobuster_dir(out, "http://10.10.10.5/")
    assert [(p.url, p.status, p.size) for p in paths] == [
        ("http://10.10.10.5/admin", 301, 312), ("http://10.10.10.5/index.php", 200, 1024)]
    assert paths[0].redirect == "http://10.10.10.5/admin/"


def test_build_url_and_comments():
    assert build_url("http", "10.0.0.1", 80) == "http://10.0.0.1/"
    assert build_url("https", "box.htb", 8443) == "https://box.htb:8443/"
    body = "<html><!-- TODO: remove admin:admin --><!--[if IE]>x<![endif]--><!-- --></html>"
    assert html_comments(body) == ["TODO: remove admin:admin"]


def test_smb_parsers():
    smbclient = ("\n\tSharename       Type      Comment\n\t---------       ----      -------\n"
                 "\tADMIN$          Disk      Remote Admin\n\tBackups         Disk      \n"
                 "\tIPC$            IPC       Remote IPC\n")
    assert parse_smbclient_shares(smbclient) == ["ADMIN$", "Backups", "IPC$"]
    nxc = ("SMB  10.10.11.42  445  DC01  Share           Permissions     Remark\n"
           "SMB  10.10.11.42  445  DC01  Backups         READ            \n"
           "SMB  10.10.11.42  445  DC01  Uploads         READ,WRITE      \n")
    assert parse_nxc_shares(nxc) == [("Backups", "READ"), ("Uploads", "READ,WRITE")]


def test_ldap_parsers():
    out = ("dn:\nnamingContexts: DC=corp,DC=htb\nnamingContexts: CN=Configuration,DC=corp,DC=htb\n"
           "defaultNamingContext: DC=corp,DC=htb\ndnsHostName: DC01.corp.htb\n")
    info = parse_rootdse(out)
    assert info["defaultNamingContext"] == "DC=corp,DC=htb" and len(info["namingContexts"]) == 2
    assert dn_to_domain(info["defaultNamingContext"]) == "corp.htb"
    assert dn_to_domain("CN=x") is None


def test_axfr():
    ok = ("; <<>> DiG 9.18 <<>> axfr friendzone.red @10.10.10.123\n"
          "friendzone.red.  604800 IN SOA localhost. root.localhost. 2 604800 86400 2419200 604800\n"
          "administrator1.friendzone.red. 604800 IN A 127.0.0.1\n"
          "hr.friendzone.red. 604800 IN A 127.0.0.1\n"
          ";; XFR size: 8 records (messages 1, bytes 289)\n")
    assert parse_axfr(ok, "friendzone.red") == ["friendzone.red", "administrator1.friendzone.red",
                                                "hr.friendzone.red"]
    assert parse_axfr("; Transfer failed.\n", "friendzone.red") == []


def test_searchsploit_helpers():
    assert build_query(Service(port=80, product="Apache httpd", version="2.4.49")) == "Apache 2.4.49"
    assert build_query(Service(port=22, product="OpenSSH", version="8.9p1 Ubuntu 3")) == "OpenSSH 8.9"
    assert build_query(Service(port=445, product="", version="")) is None
    js = '{"SEARCH": "x", "RESULTS_EXPLOIT": [{"Title": "T", "EDB-ID": "1", "Path": "/p"}]}'
    assert parse_searchsploit_json(js)[0]["EDB-ID"] == "1"
    assert parse_searchsploit_json("not json") == []
