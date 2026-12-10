from datetime import datetime, timedelta

from hsearch.core.findings import ExploitLead, Findings, WebPath
from hsearch.core.nmap_parser import parse_nmap_xml
from hsearch.reporting.markdown import ReportMeta, render_report


def _findings() -> Findings:
    f = Findings(target_ip="10.10.11.42")
    f.add_domain("soccer.htb")
    f.add_vhost("soc-player.soccer.htb")
    f.add_tech("http://soccer.htb/", "nginx 1.18.0")
    f.add_paths("http://soccer.htb/", [WebPath("http://soccer.htb/tiny", 301, 178, "http://soccer.htb/tiny/")])
    f.add("ftp", "Anonymous FTP login on 21", severity="high", port=21)
    f.add("smb", "SMB signing not required", severity="low", port=445)
    f.add_exploit(ExploitLead("Apache 2.4.49", "Apache 2.4.49 - Path Traversal & RCE", "multiple/webapps/50383.sh",
                              "50383", 8443))
    f.suggest("Browse share: smbclient -N //10.10.11.42/Backups")
    f.skip("WAF detection on 80: skipped (wafw00f not installed)")
    return f


def _meta(status="COMPLETED"):
    start = datetime(2026, 12, 10, 12, 0, 0)
    return ReportMeta(target="10.10.11.42", ip="10.10.11.42", profile="standard", started=start,
                      finished=start + timedelta(minutes=7), status=status, workspace="hsearch_x")


def test_report_sections(nmap_xml_path):
    host = parse_nmap_xml(nmap_xml_path)[0]
    md = render_report(_meta(), host, _findings())
    for heading in ("# hsearch report - 10.10.11.42", "## Executive summary", "## /etc/hosts",
                    "## Open ports & services", "## Hostnames, domains & vhosts", "## Web technologies",
                    "## Web content discovered", "## Service findings", "## Exploit leads (searchsploit)",
                    "## Suggested next steps", "## Skipped checks"):
        assert heading in md, heading
    assert "echo '10.10.11.42 soccer.htb soc-player.soccer.htb' | sudo tee -a /etc/hosts" in md
    assert "| 8443 | tcp | ssl/http | Apache httpd 2.4.49 |" in md
    assert "50383" in md and "0:07:00" in md
    assert "Partial" not in md and "partial" not in md
    # High-severity findings are listed before low ones.
    assert md.index("Anonymous FTP login on 21") < md.index("SMB signing not required")


def test_interrupted_report_without_host():
    md = render_report(_meta("INTERRUPTED"), None, Findings())
    assert "**Status: INTERRUPTED**" in md and "partial" in md
    assert "_No open ports recorded._" in md
    assert "## /etc/hosts" not in md
    assert "- [ ] " in md  # generic next steps still present


def test_markdown_table_escaping(nmap_xml_path):
    f = Findings(target_ip="10.10.11.42")
    f.add("web", "pipe | in title", severity="medium", port=80)
    md = render_report(_meta(), None, f)
    assert "pipe \\| in title" in md
