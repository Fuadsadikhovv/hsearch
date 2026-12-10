# hsearch

**Automated initial reconnaissance for Hack The Box machines.**

`hsearch` runs the enumeration you would otherwise type by hand at the start of every HTB box:

1. a full TCP port sweep;
2. a targeted `-sC -sV` scan;
3. service-specific checks for every service it finds, run in parallel;
4. a `report.md` that lists findings, the `/etc/hosts` line to add, exploit leads and next steps.

It is built around the tools that ship with **Parrot OS Security / HTB Pwnbox / Kali**. Missing tools never crash a run. `hsearch` falls back to an alternative where one exists, or skips that one check and says so in the terminal and in the report.

> ⚠️ **Disclaimer:** `hsearch` is for **authorized testing only**, such as Hack The Box, TryHackMe or your own lab. Scanning systems you do not have explicit permission to test is illegal in most countries. The authors take no responsibility for misuse.

---

## Features

| Area | What happens |
|---|---|
| **Workspace** | Creates `./hsearch_<target>_<timestamp>/` with `nmap/ web/ smb/ ftp/ dns/ ldap/ misc/ exploits/` subfolders. Every raw tool output is kept. |
| **Port scanning** | Phase 1: `nmap -p- --min-rate`. Phase 2: `nmap -sC -sV` (plus `-O` as root) on open ports only, saved as normal, grepable and XML. Optional `--udp` top-ports scan. |
| **Hostname discovery** | Finds `*.htb` names from HTTP redirects, nmap `http-title`, TLS certificate CN/SANs, AD LDAP banners, SMB/RDP NTLM info, DNS PTR records and AXFR. Prints the exact `/etc/hosts` line to add. |
| **HTTP/HTTPS** (any port nmap tags as HTTP) | <ul><li>Headers and banner: `curl -i -s -k`</li><li>Fingerprinting: `whatweb`, `wafw00f`</li><li>Content checks: `robots.txt`, `sitemap.xml`, `/.well-known/`, HTML comments, emails</li><li>Exposed files: `.git/`, `.env`, `phpinfo`, `server-status`</li><li>Swagger / OpenAPI / GraphQL / actuator endpoints</li><li>Directory busting: `ffuf` → `feroxbuster` → `gobuster`</li><li>Vhost fuzzing with a computed baseline filter</li><li>`wpscan` when WordPress is detected</li><li>Tech-specific hints: Tomcat, Jenkins, Grafana, Laravel and more</li><li>`nikto` and `nuclei` in the `full` profile</li></ul> |
| **SMB** (139/445) | `smbclient -N -L`, `nxc`/`crackmapexec` null and guest `--shares`, `enum4linux-ng -A`, signing check |
| **FTP** (21) | Anonymous login plus a recursive listing (read-only, Python `ftplib`) |
| **DNS** (53) | PTR lookup, ANY/NS/MX/TXT/SOA queries, `dig axfr` zone transfer for every known domain |
| **AD / LDAP / Kerberos** (88/389/636/3268) | Anonymous rootDSE → base DN → domain. Anonymous user listing. Credential-like descriptions. Kerberos hints (kerbrute, AS-REP roasting, BloodHound). |
| **Other services** | <ul><li>NFS: `showmount -e`</li><li>SNMP: `snmpwalk -c public`</li><li>SSH: banner and auth methods</li><li>Redis and memcached: unauthenticated check</li><li>MySQL/MSSQL/PostgreSQL/MongoDB: banner and hints</li><li>rsync: module listing</li><li>SMTP, RDP, WinRM and Telnet</li></ul> |
| **Exploit hints** | `searchsploit --json "<product> <version>"` for every versioned service. Read-only; nothing is executed. |
| **Report** | `report.md` contains: <ul><li>executive summary</li><li>ports and versions</li><li>`/etc/hosts` line</li><li>vhosts</li><li>technologies</li><li>discovered paths</li><li>findings, ranked by severity</li><li>searchsploit leads</li><li>skipped checks</li><li>a checklist of manual next steps</li></ul> |
| **UX** | <ul><li>`rich` console output</li><li>modules run in parallel (`--threads`)</li><li>a timeout on every command</li><li>clean **Ctrl+C**: child processes are killed and a partial report is still written</li></ul> |

### Vhost fuzzing baseline

On HTB, an unknown `Host:` header usually returns a redirect or a default page. Before fuzzing, hsearch requests two random subdomains such as `hs3fa9c1.box.htb` and builds a filter from the responses:

* identical size → `-fs <size>`
* the hostname is reflected in the body, but the word count is stable → `-fw <words>`
* the line count is stable → `-fl <lines>`
* everything varies → ffuf auto-calibration (`-ac`)

Results are checked against the baseline a second time, so default pages never appear as vhosts.

---

## Installation

Requires **Python ≥ 3.9**. The only Python dependency is `rich`.

### Parrot OS / HTB Pwnbox / Kali

```bash
# recommended: pipx keeps it isolated and puts `hsearch` on your PATH
sudo apt install -y pipx && pipx ensurepath
pipx install git+https://github.com/Fuadsadikhovv/hsearch.git

# or from a clone
git clone https://github.com/Fuadsadikhovv/hsearch.git && cd hsearch
pipx install .            # or: python3 -m venv .venv && .venv/bin/pip install -e .
```

Most of the external tools are pre-installed on Parrot and Pwnbox. To add anything missing:

```bash
sudo apt install -y nmap ffuf feroxbuster gobuster whatweb wafw00f nikto nuclei \
  smbclient enum4linux-ng netexec wpscan exploitdb nfs-common snmp ldap-utils dnsutils seclists
```

### Ubuntu / Debian

Ubuntu blocks system-wide `pip install` (PEP 668), so use `pipx` or a venv:

```bash
sudo apt install -y pipx nmap gobuster curl dnsutils ldap-utils smbclient nfs-common snmp
pipx install git+https://github.com/Fuadsadikhovv/hsearch.git
# SecLists (wordlists):
sudo git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists
```

Check what hsearch can find on your system:

```bash
hsearch --check-deps
```

---

## Usage

```text
hsearch <target> [options]

target                IP, hostname, or URL (http://box.htb:8080)
-d, --domain DOMAIN   domain for vhost fuzzing / AXFR (auto-detected when possible)
--profile P           fast | standard (default) | full
--web-only            only web modules, no nmap (80/443 or the URL's port)
--skip-nmap           skip nmap; use --ports (or the URL port)
-p, --ports LIST      use these ports instead of full discovery: 22,80,8000-8100
--udp                 add a top-N UDP scan (needs root)
-w, --wordlist PATH   directory wordlist
--vhost-wordlist PATH subdomain wordlist
-o, --output DIR      output directory
-t, --threads N       parallel modules (default 4)
--timeout SEC         per-command timeout (default from profile)
--check-deps          show detected tools and wordlists
-v, --verbose         verbose output
```

### Examples

```bash
# Typical first command on a fresh box
hsearch 10.10.11.42

# Domain is known (or was printed by a previous run): enables vhost fuzzing and AXFR
hsearch 10.10.11.42 -d box.htb

# As root: SYN scan, OS detection and the UDP sweep, plus nikto/nuclei
sudo hsearch 10.10.11.42 --profile full --udp

# Quick look
hsearch 10.10.11.42 --profile fast

# Only the web app on a non-standard port (after adding it to /etc/hosts)
hsearch http://dev.box.htb:8080 --web-only

# You already ran nmap; just enumerate selected ports
hsearch 10.10.11.42 --skip-nmap --ports 80,445,5985
```

### Profiles

| | fast | standard | full |
|---|---|---|---|
| nmap `--min-rate` | 5000 | 3000 | 2000 |
| dir wordlist | `common.txt` | `raft-medium-directories` | `directory-list-2.3-medium` |
| extensions | none | php, txt | php, txt, html, bak, old, zip |
| vhost fuzzing | ✔ | ✔ | ✔ |
| nikto / nuclei | ✘ | ✘ | ✔ |
| UDP top ports (`--udp`) | 20 | 50 | 100 |

### Output layout

```text
hsearch_10.10.11.42_20261210_153000/
├── report.md            ← start here
├── nmap/                full_tcp.{nmap,gnmap,xml}, services.*, udp_*.*
├── web/                 headers_80.txt, content_80.md, whatweb_80.txt, dirs_80_ffuf.json, vhosts_80.json …
├── smb/  ftp/  dns/  ldap/  misc/
└── exploits/            searchsploit_<port>_<query>.json
```

---

## Architecture

```text
hsearch/
├── cli.py               argument parsing, --check-deps
├── config.py            scan profiles
├── core/
│   ├── engine.py        orchestration: nmap → name harvesting → staged module dispatch → report
│   ├── runner.py        subprocess wrapper: arg lists only (no shell), timeouts, process-group kill
│   ├── deps.py          tool and wordlist detection with fallbacks
│   ├── nmap_parser.py   Nmap XML → Host/Service objects, hostname/domain harvesting
│   ├── http.py          stdlib HTTP client (no redirects, no TLS verification)
│   ├── target.py        IP/hostname/URL parsing and validation
│   ├── workspace.py     output directory
│   └── findings.py      thread-safe results store
├── modules/
│   ├── base.py          BaseModule + ModuleContext
│   ├── nmap_scan.py     phase 1/2 TCP and UDP scans
│   ├── web.py           WebProbeModule (stage 1) + WebEnumModule (stage 2)
│   ├── vhost.py         baseline filter logic
│   ├── smb.py  ftp.py  dns.py  ldap_ad.py  misc_services.py  exploit_hints.py
└── reporting/
    ├── markdown.py      report.md renderer
    └── console.py       rich output
```

Modules run in two **stages**:

* **Stage 1** is fast discovery: web headers, redirects and TLS SANs, plus anonymous LDAP. These checks often reveal the box's domain.
* **Stage 2** is everything else: directory and vhost fuzzing, DNS AXFR, SMB, and so on. It runs with the domains found in stage 1 already known.

Within a stage, jobs run concurrently. Each HTTP port is its own job.

### Writing a module

```python
from hsearch.modules.base import BaseModule, ModuleContext

class MyModule(BaseModule):
    name = "mything"
    stage = 2

    def match(self, service):              # decide from nmap data
        return service.port == 1337

    def run(self, ctx: ModuleContext, services):
        tool = ctx.tool("mytool", purpose="my check")   # records a skip if missing
        if tool:
            res = ctx.run([tool, ctx.ip], out=("misc", "mything.txt"))
            if "secret" in res.stdout:
                ctx.findings.add(self.name, "Found the secret", severity="high", port=1337)
```

Then register it in `hsearch/modules/__init__.py`.

---

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
```

The tests cover:

* Nmap XML parsing and name harvesting
* dependency and wordlist resolution
* vhost baseline filtering
* report generation, including interrupted runs
* target validation
* runner timeouts and injection safety
* service → module dispatch
* parsers for each tool's output

## License

MIT. See [LICENSE](LICENSE).
