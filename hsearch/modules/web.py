"""HTTP/HTTPS enumeration.

Two modules:

* :class:`WebProbeModule` (stage 1) - headers, redirects and TLS SANs. Fast,
  and it discovers the ``*.htb`` name that everything else needs.
* :class:`WebEnumModule` (stage 2) - content checks, fingerprinting, directory
  and vhost fuzzing, technology-specific follow-ups.
"""

from __future__ import annotations

import json
import re
import socket
from html import unescape
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from hsearch.core import deps
from hsearch.core.findings import WebPath
from hsearch.core.http import HttpResponse, http_get
from hsearch.core.nmap_parser import Service, base_domain, hostnames_from_ssl_cert
from hsearch.core.target import is_ip, is_valid_hostname
from hsearch.modules.base import BaseModule, ModuleContext
from hsearch.modules.vhost import FilterSpec, ResponseSig, compute_baseline, matches_baseline, random_label

DIR_MATCH_CODES = "200,204,301,302,307,308,401,403,405,500"
INTERESTING_FILES: Dict[str, Tuple[str, str, str]] = {
    # path: (content marker or "", severity, title)
    "/.git/HEAD": ("ref:", "high", "Exposed .git repository (use git-dumper)"),
    "/.env": ("=", "high", "Exposed .env file"),
    "/.svn/entries": ("", "medium", "Exposed .svn metadata"),
    "/.DS_Store": ("", "low", "Exposed .DS_Store"),
    "/server-status": ("Apache", "medium", "Apache server-status exposed"),
    "/phpinfo.php": ("phpinfo", "medium", "phpinfo() page exposed"),
    "/info.php": ("phpinfo", "medium", "phpinfo() page exposed"),
    "/.well-known/security.txt": ("", "info", "security.txt present"),
    "/.well-known/openid-configuration": ("issuer", "low", "OpenID configuration exposed"),
}
API_PATHS = ["/swagger.json", "/swagger/index.html", "/swagger-ui.html", "/swagger-ui/", "/api-docs",
             "/v2/api-docs", "/v3/api-docs", "/openapi.json", "/api/swagger.json", "/api", "/api/v1",
             "/graphql", "/actuator", "/actuator/env"]
TECH_HINTS: Dict[str, Tuple[str, str]] = {
    "wordpress": ("medium", "WordPress: enumerate users/plugins (wpscan -e u,vp --plugins-detection aggressive), "
                            "check xmlrpc.php"),
    "joomla": ("medium", "Joomla: run joomscan, check /administrator and CVE-2023-23752 (unauth info leak)"),
    "drupal": ("medium", "Drupal: run droopescan, check Drupalgeddon2 (CVE-2018-7600) on older versions"),
    "tomcat": ("medium", "Tomcat: try /manager/html with default creds (tomcat:s3cret, admin:admin), "
                         "deploy WAR if accessible"),
    "jenkins": ("medium", "Jenkins: check /script console, /signup, and version-specific CVEs (e.g. CVE-2024-23897)"),
    "gitea": ("medium", "Gitea: register an account and browse public repos/explore page"),
    "gitlab": ("medium", "GitLab: check /explore, /help version, user enumeration via /api/v4/users"),
    "grafana": ("medium", "Grafana: try admin:admin, check CVE-2021-43798 path traversal"),
    "phpmyadmin": ("medium", "phpMyAdmin: try default creds root:(blank) / root:root"),
    "werkzeug": ("medium", "Werkzeug: check /console (debug PIN), SSTI in Flask apps"),
    "flask": ("low", "Flask: test template inputs for SSTI ({{7*7}})"),
    "express": ("low", "Node/Express: test for prototype pollution, SSRF, and JSON injection"),
    "laravel": ("medium", "Laravel: check for debug mode, /.env, and CVE-2021-3129 (Ignition)"),
    "php": ("info", "PHP: fuzz for .php files and test LFI/file upload where applicable"),
    "iis": ("low", "IIS: check for short-name (tilde) disclosure, .aspx/.asp extensions, WebDAV"),
    "webdav": ("medium", "WebDAV: test PUT/MOVE with davtest/cadaver"),
    "nagios": ("medium", "Nagios: try nagiosadmin:nagiosadmin and version CVEs"),
    "moodle": ("medium", "Moodle: check version and known RCE/auth bypass CVEs"),
    "umbraco": ("medium", "Umbraco: authenticated RCE on older versions"),
    "cacti": ("medium", "Cacti: check CVE-2022-46169 (unauth RCE)"),
    "spring": ("medium", "Spring: check /actuator endpoints and Spring4Shell"),
}
_NOISE_TECH = {"country", "ip", "title", "redirectlocation", "uncommonheaders", "html5", "script",
               "x-ua-compatible", "meta-author", "frame", "passwordfield", "strict-transport-security",
               "x-frame-options", "x-xss-protection", "content-language", "via-proxy", "access-control-allow-methods"}


# --------------------------------------------------------------------------- helpers

def _default_port(scheme: str, port: int) -> bool:
    return (scheme == "http" and port == 80) or (scheme == "https" and port == 443)


def build_url(scheme: str, host: str, port: int, path: str = "/") -> str:
    """Build ``scheme://host[:port]/path`` (port omitted when default)."""
    hostport = host if _default_port(scheme, port) else f"{host}:{port}"
    if ":" in host and not host.startswith("["):  # IPv6
        hostport = f"[{host}]" if _default_port(scheme, port) else f"[{host}]:{port}"
    return f"{scheme}://{hostport}{path}"


def resolves_to(name: str, ip: str) -> bool:
    try:
        return socket.gethostbyname(name) == ip
    except OSError:
        return False


def parse_whatweb(text: str) -> List[Tuple[str, List[str]]]:
    """Parse WhatWeb brief output into ``[(plugin, [values...]), ...]``."""
    results: List[Tuple[str, List[str]]] = []
    seen = set()
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        m = re.match(r"^\S+\s+\[[^\]]*\]\s*(.*)$", line)
        if not m:
            continue
        body = m.group(1)
        tokens, depth, cur = [], 0, ""
        for ch in body:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            if ch == "," and depth == 0:
                tokens.append(cur.strip())
                cur = ""
            else:
                cur += ch
        if cur.strip():
            tokens.append(cur.strip())
        for tok in tokens:
            nm = re.match(r"^([^\[]+)((?:\[[^\]]*\])*)$", tok)
            if not nm:
                continue
            name = nm.group(1).strip()
            values = re.findall(r"\[([^\]]*)\]", nm.group(2))
            key = (name.lower(), tuple(values))
            if name and key not in seen:
                seen.add(key)
                results.append((name, values))
    return results


def parse_gobuster_dir(text: str, base_url: str) -> List[WebPath]:
    """Parse ``gobuster dir`` output lines."""
    out: List[WebPath] = []
    rx = re.compile(r"^(/?\S*)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?(?:\s*\[-->\s*(.+?)\])?\s*$")
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m|\r", "", line).strip()
        m = rx.match(line)
        if m:
            path = m.group(1) if m.group(1).startswith("/") else "/" + m.group(1)
            out.append(WebPath(url=urljoin(base_url, path.lstrip("/")) if base_url.endswith("/")
                               else base_url + path, status=int(m.group(2)),
                               size=int(m.group(3)) if m.group(3) else None, redirect=m.group(4) or ""))
    return out


def parse_ffuf_json(path_text: str) -> List[dict]:
    """Return the ``results`` array from an ffuf JSON output file's text."""
    try:
        return json.loads(path_text).get("results", [])
    except (ValueError, AttributeError):
        return []


def html_comments(body: str) -> List[str]:
    out = []
    for c in re.findall(r"<!--(.*?)-->", body, re.S):
        c = " ".join(c.split())
        if len(c) > 3 and not c.startswith("[if") and not c.startswith("<![endif]") and c not in out:
            out.append(c[:300])
    return out[:40]


def page_title(body: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    return unescape(" ".join(m.group(1).split()))[:150] if m else ""


def _sig(resp: HttpResponse) -> ResponseSig:
    return ResponseSig(resp.status, resp.size, resp.words, resp.lines)


def _foreign_redirect_host(location: str, ip: str) -> Optional[str]:
    """Hostname from a Location header, if it points to a name (not our IP)."""
    if not location:
        return None
    host = urlsplit(location).hostname if "://" in location else None
    if host and not is_ip(host) and is_valid_hostname(host) and host != ip:
        return host.lower()
    return None


# --------------------------------------------------------------------------- stage 1

class WebProbeModule(BaseModule):
    """Headers, redirect-to-hostname detection and TLS SAN extraction."""

    name = "web-probe"
    stage = 1
    per_service = True

    def match(self, service: Service) -> bool:
        return service.protocol == "tcp" and service.is_http

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        for svc in services:
            if ctx.stopped:
                return
            self._probe(ctx, svc)

    def _probe(self, ctx: ModuleContext, svc: Service) -> None:
        url = build_url(svc.scheme, ctx.ip, svc.port)
        port = svc.port
        ctx.ui.info(f"[web:{port}] probing {url}")

        # Headers via curl (raw output saved), falling back to stdlib.
        curl = deps.resolve_tool("curl")
        location = ""
        if curl:
            res = ctx.run([curl, "-i", "-s", "-k", "-m", "15", "-A", "Mozilla/5.0 hsearch", url],
                          out=("web", f"headers_{port}.txt"), timeout=30)
            head = res.stdout.split("\r\n\r\n", 1)[0] if "\r\n\r\n" in res.stdout else res.stdout[:4000]
            headers = {}
            for line in head.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            location = headers.get("location", "")
        else:
            resp = http_get(url)
            headers = resp.headers
            location = resp.header("location")
            ctx.workspace.path("web", f"headers_{port}.txt").write_text(
                f"HTTP {resp.status}\n" + "\n".join(f"{k}: {v}" for k, v in headers.items()))

        for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-drupal-cache"):
            if headers.get(key):
                ctx.findings.add_tech(url, f"{key}: {headers[key]}")
        cookies = headers.get("set-cookie", "")
        for marker, tech in (("PHPSESSID", "PHP"), ("JSESSIONID", "Java"), ("ASP.NET", "ASP.NET"),
                             ("laravel_session", "Laravel"), ("connect.sid", "Express"),
                             ("session=eyJ", "Flask (signed cookie)")):
            if marker in cookies:
                ctx.findings.add_tech(url, tech)

        host = _foreign_redirect_host(location, ctx.ip)
        if host:
            with ctx.shared_lock:
                ctx.shared[f"vhost:{port}"] = host
            new = ctx.findings.add_domain(base_domain(host))
            ctx.findings.add_hostname(host)
            ctx.findings.add(self.name, f"Port {port} redirects to {location}",
                             f"Add '{ctx.ip} {host}' to /etc/hosts", "high", port)
            if new:
                ctx.ui.high(f"[web:{port}] redirect to {host} -> add '{ctx.ip} {host}' to /etc/hosts")

        if svc.is_ssl:
            self._tls_names(ctx, svc)

    def _tls_names(self, ctx: ModuleContext, svc: Service) -> None:
        names = hostnames_from_ssl_cert(svc.scripts.get("ssl-cert", ""))
        openssl = deps.resolve_tool("openssl")
        if openssl:
            sc = ctx.runner.run([openssl, "s_client", "-connect", f"{ctx.ip}:{svc.port}", "-showcerts"],
                                timeout=20, stdin_data="")
            m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", sc.stdout, re.S)
            if m:
                x = ctx.run([openssl, "x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
                            out=("web", f"tls_cert_{svc.port}.txt"), timeout=15, stdin_data=m.group(0))
                text = x.stdout.replace("CN = ", "commonName=").replace("CN=", "commonName=")
                names += [n for n in hostnames_from_ssl_cert(text) if n not in names]
        for n in names:
            if ctx.findings.add_hostname(n):
                ctx.ui.good(f"[web:{svc.port}] TLS certificate name: {n}")
            if "." in n:
                ctx.findings.add_domain(base_domain(n))
        if names:
            ctx.findings.add(self.name, f"TLS certificate names on {svc.port}: {', '.join(names)}",
                             severity="medium", port=svc.port)


# --------------------------------------------------------------------------- stage 2

class WebEnumModule(BaseModule):
    """Content discovery, fingerprinting, fuzzing and tech-specific checks."""

    name = "web"
    stage = 2
    per_service = True

    def match(self, service: Service) -> bool:
        return service.protocol == "tcp" and service.is_http

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        for svc in services:
            if ctx.stopped:
                return
            self._enum(ctx, svc)

    # -- target resolution ------------------------------------------------
    def _endpoint(self, ctx: ModuleContext, svc: Service) -> Tuple[str, Optional[str], Optional[str]]:
        """Return ``(base_url, host_header, vhost_name)`` for this port.

        If the discovered vhost resolves (already in /etc/hosts) we use it in the
        URL; otherwise we keep the IP and send a ``Host:`` header.
        """
        with ctx.shared_lock:
            vhost = ctx.shared.get(f"vhost:{svc.port}")
        vhost = vhost or ctx.findings.primary_domain or ctx.target.domain
        if vhost and resolves_to(vhost, ctx.ip):
            return build_url(svc.scheme, vhost, svc.port), None, vhost
        if vhost:
            return build_url(svc.scheme, ctx.ip, svc.port), vhost, vhost
        return build_url(svc.scheme, ctx.ip, svc.port), None, None

    def _enum(self, ctx: ModuleContext, svc: Service) -> None:
        port = svc.port
        url, host_hdr, vhost = self._endpoint(ctx, svc)
        label = f"[web:{port}]"
        hdr_args = ["-H", f"Host: {host_hdr}"] if host_hdr else []
        if host_hdr:
            ctx.ui.warn(f"{label} {host_hdr} does not resolve to {ctx.ip}; using Host header "
                        f"(add it to /etc/hosts for browser use)")
        ctx.ui.info(f"{label} enumerating {url}" + (f" (Host: {host_hdr})" if host_hdr else ""))

        root = http_get(url, host_header=host_hdr)
        techs_text = self._content_checks(ctx, svc, url, host_hdr, root)
        techs_text += self._fingerprint(ctx, svc, url, host_hdr)
        self._tech_followups(ctx, svc, url, host_hdr, vhost, techs_text.lower())
        if ctx.stopped:
            return
        if ctx.config.profile.run_dirbust:
            self._dirbust(ctx, svc, url, hdr_args)
        if ctx.stopped:
            return
        domain = base_domain(vhost) if vhost and not is_ip(vhost) else None
        if ctx.config.profile.run_vhost:
            if domain:
                self._vhost_fuzz(ctx, svc, domain)
            else:
                ctx.findings.skip(f"vhost fuzzing on {port}: no domain known (use -d box.htb)")
        if ctx.config.profile.run_nikto:
            self._nikto(ctx, svc, url, host_hdr)
        if ctx.config.profile.run_nuclei:
            self._nuclei(ctx, svc, url, hdr_args)

    # -- content checks ----------------------------------------------------
    def _content_checks(self, ctx: ModuleContext, svc: Service, url: str, host_hdr: Optional[str],
                        root: HttpResponse) -> str:
        port = svc.port
        notes: List[str] = [f"# {url} -> HTTP {root.status}"]
        tech_blob = " ".join(f"{k}: {v}" for k, v in root.headers.items())
        if root.status:
            title = page_title(root.body)
            if title:
                notes.append(f"title: {title}")
                ctx.findings.add_tech(url, f"Title: {title}")
            gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', root.body, re.I)
            if gen:
                ctx.findings.add_tech(url, f"Generator: {gen.group(1)}")
                tech_blob += " " + gen.group(1)
            if "wp-content" in root.body or "wp-includes" in root.body:
                tech_blob += " wordpress"
            comments = html_comments(root.body)
            if comments:
                notes.append("\n## HTML comments")
                notes += [f"- {c}" for c in comments]
                juicy = [c for c in comments if re.search(r"pass|user|todo|fixme|key|secret|admin|debug|"
                                                          r"dev|test|api|token|cred", c, re.I)]
                for c in juicy[:5]:
                    ctx.findings.add(self.name, f"Interesting HTML comment on {port}: {c[:120]}",
                                     severity="medium", port=port)
            for m in set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", root.body)):
                ctx.findings.add(self.name, f"Email on page: {m}", severity="low", port=port)
                if "." in m.split("@")[1]:
                    ctx.findings.add_hostname(m.split("@")[1])
            tech_blob += " " + root.body[:20000].lower()

        # Wildcard baseline for "interesting file" checks.
        rand = http_get(urljoin(url, random_label() + ".html"), host_header=host_hdr)
        wildcard = ResponseSig(rand.status, rand.size, rand.words, rand.lines) if rand.status == 200 else None

        robots = http_get(urljoin(url, "robots.txt"), host_header=host_hdr)
        if robots.status == 200 and re.search(r"(?im)^\s*(dis)?allow\s*:", robots.body):
            notes.append("\n## robots.txt\n" + robots.body[:5000])
            paths = re.findall(r"(?im)^\s*(?:dis)?allow\s*:\s*(\S+)", robots.body)
            wp = [WebPath(urljoin(url, p.lstrip("/")), 0) for p in paths if p not in ("/", "*")]
            if wp:
                ctx.findings.add_paths(url, wp)
                ctx.findings.add(self.name, f"robots.txt lists {len(wp)} path(s) on {port}: "
                                 + ", ".join(p for p in paths[:8]), severity="medium", port=port)
        sitemap = http_get(urljoin(url, "sitemap.xml"), host_header=host_hdr)
        if sitemap.status == 200 and "<loc>" in sitemap.body:
            locs = re.findall(r"<loc>\s*([^<]+)</loc>", sitemap.body)
            notes.append("\n## sitemap.xml\n" + "\n".join(locs[:200]))
            ctx.findings.add(self.name, f"sitemap.xml with {len(locs)} URL(s) on {port}", severity="low", port=port)
            for loc in locs:
                h = urlsplit(loc).hostname
                if h and not is_ip(h):
                    ctx.findings.add_hostname(h)

        for path, (marker, sev, title) in INTERESTING_FILES.items():
            if ctx.stopped:
                break
            r = http_get(urljoin(url, path.lstrip("/")), host_header=host_hdr)
            if r.status != 200 or (wildcard and matches_baseline(_sig(r), FilterSpec("size", [wildcard.size]))):
                continue
            if marker and marker.lower() not in r.body.lower():
                continue
            if path == "/.env" and "<html" in r.body.lower():
                continue
            ctx.findings.add(self.name, f"{title}: {urljoin(url, path.lstrip('/'))}", severity=sev, port=port)
            ctx.findings.add_paths(url, [WebPath(urljoin(url, path.lstrip("/")), 200, r.size)])
            notes.append(f"\n## {path}\n{r.body[:2000]}")
            if sev == "high":
                ctx.ui.high(f"[web:{port}] {title}")
                if ".git" in path:
                    ctx.findings.suggest(f"Dump the git repo: git-dumper {urljoin(url, '.git/')} ./gitdump")

        for path in API_PATHS:
            if ctx.stopped:
                break
            r = http_get(urljoin(url, path.lstrip("/")), host_header=host_hdr)
            if wildcard and matches_baseline(_sig(r), FilterSpec("size", [wildcard.size])):
                continue
            body = r.body.lower()
            if r.status == 200 and ("swagger" in body or "openapi" in body or body.lstrip().startswith(("{", "["))):
                ctx.findings.add(self.name, f"API endpoint/documentation: {urljoin(url, path.lstrip('/'))}",
                                 severity="medium", port=port)
                ctx.findings.add_paths(url, [WebPath(urljoin(url, path.lstrip("/")), r.status, r.size)])
            elif path == "/graphql" and r.status in (200, 400, 405) and ("graphql" in body or "query" in body):
                ctx.findings.add(self.name, f"GraphQL endpoint: {urljoin(url, 'graphql')}",
                                 severity="medium", port=port)
                ctx.findings.suggest("GraphQL found: run an introspection query / graphql-voyager")

        ctx.workspace.path("web", f"content_{port}.md").write_text("\n".join(notes), encoding="utf-8")
        return tech_blob

    # -- fingerprinting ---------------------------------------------------
    def _fingerprint(self, ctx: ModuleContext, svc: Service, url: str, host_hdr: Optional[str]) -> str:
        port = svc.port
        blob = ""
        whatweb = ctx.tool("whatweb", purpose=f"tech fingerprinting on {port}")
        if whatweb:
            cmd = [whatweb, "--color=never", "--no-errors", "-a", "1", url]
            if host_hdr:
                cmd[1:1] = ["--header", f"Host: {host_hdr}"]
            res = ctx.run(cmd, out=("web", f"whatweb_{port}.txt"), timeout=120)
            for name, values in parse_whatweb(res.stdout):
                if name.lower() in _NOISE_TECH:
                    if name.lower() == "redirectlocation" and values:
                        host = _foreign_redirect_host(values[0], ctx.ip)
                        if host:
                            ctx.findings.add_hostname(host)
                            ctx.findings.add_domain(base_domain(host))
                    continue
                if name.lower() == "email":
                    for v in values:
                        ctx.findings.add(self.name, f"Email: {v}", severity="low", port=port)
                    continue
                text = f"{name} {' '.join(values)}".strip()
                ctx.findings.add_tech(url, text)
                blob += " " + text
        wafw00f = ctx.tool("wafw00f", purpose=f"WAF detection on {port}")
        if wafw00f:
            res = ctx.run([wafw00f, "-a", url], out=("web", f"wafw00f_{port}.txt"), timeout=120)
            m = re.search(r"is behind (.+?)(?: WAF|\n|$)", re.sub(r"\x1b\[[0-9;]*m", "", res.stdout))
            if m:
                ctx.findings.add(self.name, f"WAF detected on {port}: {m.group(1).strip()}",
                                 severity="medium", port=port)
        return blob

    # -- tech-specific -----------------------------------------------------
    def _tech_followups(self, ctx: ModuleContext, svc: Service, url: str, host_hdr: Optional[str],
                        vhost: Optional[str], blob: str) -> None:
        port = svc.port
        for key, (sev, hint) in TECH_HINTS.items():
            if re.search(rf"\b{re.escape(key)}\b", blob):
                ctx.findings.add_tech(url, key.capitalize())
                ctx.findings.suggest(f"[{port}] {hint}")
                if sev in ("medium", "high"):
                    ctx.findings.add(self.name, f"{key.capitalize()} detected on {port}", severity=sev, port=port)
        if re.search(r"\bwordpress\b", blob):
            wpscan = ctx.tool("wpscan", purpose=f"WordPress scan on {port}")
            if wpscan:
                cmd = [wpscan, "--url", url, "--no-banner", "--disable-tls-checks", "--random-user-agent",
                       "-e", "vp,vt,u1-10", "--format", "cli-no-color", "--no-update"]
                if host_hdr:
                    cmd += ["--vhost", host_hdr]
                with ctx.ui.status(f"[web:{port}] wpscan"):
                    res = ctx.run(cmd, out=("web", f"wpscan_{port}.txt"))
                users = re.findall(r"^\[\+\] ([^\s]+)\n\s*\| Found By", res.stdout, re.M)
                if users:
                    ctx.findings.add(self.name, f"WordPress users on {port}: {', '.join(users)}",
                                     severity="high", port=port)
                if "[!]" in res.stdout and "vulnerabilit" in res.stdout.lower():
                    ctx.findings.add(self.name, f"wpscan reported issues on {port} (see web/wpscan_{port}.txt)",
                                     severity="medium", port=port)
        if "tomcat" in blob:
            r = http_get(urljoin(url, "manager/html"), host_header=host_hdr)
            if r.status in (401, 403):
                ctx.findings.add(self.name, f"Tomcat manager at {urljoin(url, 'manager/html')} (HTTP {r.status})",
                                 severity="medium", port=port)

    # -- directory brute-force --------------------------------------------
    def _dirbust(self, ctx: ModuleContext, svc: Service, url: str, hdr_args: List[str]) -> None:
        port = svc.port
        prof = ctx.config.profile
        wl = deps.resolve_wordlist(f"dir_{prof.dir_wordlist_size}", ctx.config.wordlist)
        if wl is None:
            msg = f"directory fuzzing on {port}: no wordlist found (install seclists or use --wordlist)"
            ctx.findings.skip(msg)
            ctx.ui.warn(msg)
            return
        hit = deps.resolve_tool_name("ffuf", "feroxbuster", "gobuster")
        if hit is None:
            msg = f"directory fuzzing on {port}: skipped (ffuf / feroxbuster / gobuster not installed)"
            ctx.findings.skip(msg)
            ctx.ui.warn(msg)
            return
        tool, path = hit
        exts = {"fast": "", "standard": "php,txt", "full": "php,txt,html,bak,old,zip"}[prof.name]
        threads = str(prof.fuzz_threads)
        out_file = ctx.workspace.path("web", f"dirs_{port}_{tool}.{'json' if tool == 'ffuf' else 'txt'}")
        results: List[WebPath] = []
        with ctx.ui.status(f"[web:{port}] directory fuzzing with {tool} ({wl.name})"):
            if tool == "ffuf":
                cmd = [path, "-u", url.rstrip("/") + "/FUZZ", "-w", str(wl), "-t", threads, "-ac",
                       "-mc", DIR_MATCH_CODES, "-of", "json", "-o", str(out_file), "-noninteractive", "-s"]
                if exts:
                    cmd += ["-e", ",".join("." + e for e in exts.split(","))]
                ctx.run(cmd + hdr_args, out=("web", f"dirs_{port}_ffuf.log"))
                if out_file.is_file():
                    for r in parse_ffuf_json(out_file.read_text(errors="replace")):
                        results.append(WebPath(r.get("url", ""), int(r.get("status", 0)), r.get("length"),
                                               r.get("redirectlocation", "")))
            elif tool == "feroxbuster":
                cmd = [path, "-u", url, "-w", str(wl), "-t", threads, "-k", "--json", "-o", str(out_file),
                       "--silent", "--no-state", "-d", "2", "-s", DIR_MATCH_CODES]
                if exts:
                    cmd += ["-x", exts]
                ctx.run(cmd + hdr_args, out=("web", f"dirs_{port}_feroxbuster.log"))
                if out_file.is_file():
                    for line in out_file.read_text(errors="replace").splitlines():
                        try:
                            r = json.loads(line)
                        except ValueError:
                            continue
                        if r.get("type") == "response":
                            results.append(WebPath(r.get("url", ""), int(r.get("status", 0)),
                                                   r.get("content_length")))
            else:
                cmd = [path, "dir", "-u", url, "-w", str(wl), "-t", threads, "-k", "-q", "--ne", "-o",
                       str(out_file)]
                rand = http_get(urljoin(url, random_label()),
                                host_header=hdr_args[1].split(": ", 1)[1] if hdr_args else None)
                if rand.status not in (0, 404):
                    cmd += ["-b", "404", "--xl", str(rand.size)]
                if exts:
                    cmd += ["-x", exts]
                res = ctx.run(cmd + hdr_args, out=("web", f"dirs_{port}_gobuster.log"))
                text = out_file.read_text(errors="replace") if out_file.is_file() else res.stdout
                results = parse_gobuster_dir(text, url)
        results = [r for r in results if r.url]
        if results:
            ctx.findings.add_paths(url, results)
            ctx.ui.good(f"[web:{port}] {len(results)} path(s) found with {tool}")
            interesting = [r for r in results if re.search(
                r"admin|login|upload|backup|config|dev|api|console|dashboard|\.git|\.env|phpmyadmin|"
                r"manager|debug|test|old|\.bak|\.zip", r.url, re.I)]
            for r in interesting[:10]:
                ctx.findings.add(self.name, f"Interesting path {r.url} ({r.status})", severity="medium", port=port)
        else:
            ctx.ui.info(f"[web:{port}] no paths found by {tool}")

    # -- vhost fuzzing -----------------------------------------------------
    def vhost_baseline(self, ctx: ModuleContext, svc: Service, domain: str) -> FilterSpec:
        url = build_url(svc.scheme, ctx.ip, svc.port)
        sigs = [_sig(http_get(url, host_header=f"{random_label()}.{domain}")) for _ in range(2)]
        return compute_baseline(sigs)

    def _vhost_fuzz(self, ctx: ModuleContext, svc: Service, domain: str) -> None:
        port = svc.port
        key = f"vhostfuzz:{domain}:{port}"
        with ctx.shared_lock:
            if ctx.shared.get(key):
                return
            ctx.shared[key] = True
        wl = deps.resolve_wordlist("vhost", ctx.config.vhost_wordlist)
        if wl is None:
            msg = f"vhost fuzzing on {port}: no subdomain wordlist (install seclists or --vhost-wordlist)"
            ctx.findings.skip(msg)
            ctx.ui.warn(msg)
            return
        hit = deps.resolve_tool_name("ffuf", "gobuster")
        if hit is None:
            msg = f"vhost fuzzing on {port}: skipped (ffuf / gobuster not installed)"
            ctx.findings.skip(msg)
            ctx.ui.warn(msg)
            return
        tool, path = hit
        spec = self.vhost_baseline(ctx, svc, domain)
        url = build_url(svc.scheme, ctx.ip, svc.port)
        ctx.ui.info(f"[web:{port}] vhost fuzzing *.{domain} with {tool} ({spec.describe()})")
        found: List[str] = []
        with ctx.ui.status(f"[web:{port}] vhost fuzzing *.{domain}"):
            if tool == "ffuf":
                out_file = ctx.workspace.path("web", f"vhosts_{port}.json")
                cmd = [path, "-u", url, "-H", f"Host: FUZZ.{domain}", "-w", str(wl), "-t",
                       str(ctx.config.profile.fuzz_threads), "-mc", "all", "-fc", "400",
                       "-of", "json", "-o", str(out_file), "-noninteractive", "-s"] + spec.ffuf_args()
                if spec.mode == "none":
                    cmd.append("-ac")
                ctx.run(cmd, out=("web", f"vhosts_{port}_ffuf.log"))
                if out_file.is_file():
                    for r in parse_ffuf_json(out_file.read_text(errors="replace")):
                        word = (r.get("input") or {}).get("FUZZ", "")
                        sig = ResponseSig(int(r.get("status", 0)), int(r.get("length", 0)),
                                          int(r.get("words", 0)), int(r.get("lines", 0)))
                        if word and not matches_baseline(sig, spec):
                            found.append(f"{word}.{domain}")
            else:
                out_file = ctx.workspace.path("web", f"vhosts_{port}.txt")
                cmd = [path, "vhost", "-u", url, "--domain", domain, "--append-domain", "-w", str(wl),
                       "-t", str(ctx.config.profile.fuzz_threads), "-k", "-q", "--ne", "-o", str(out_file)]
                if spec.mode == "size":
                    cmd += ["--xl", ",".join(map(str, spec.values))]
                res = ctx.run(cmd, out=("web", f"vhosts_{port}_gobuster.log"))
                text = out_file.read_text(errors="replace") if out_file.is_file() else res.stdout
                for m in re.finditer(r"(?:Found:\s*)?([A-Za-z0-9.-]+\." + re.escape(domain) + r")\b.*?Status:\s*(\d+)",
                                     text):
                    found.append(m.group(1).lower())
        found = sorted(set(found))
        for name in found:
            ctx.findings.add_vhost(name)
            ctx.findings.add(self.name, f"Virtual host discovered: {name}", f"port {port}", "high", port)
            ctx.ui.high(f"[web:{port}] vhost found: {name}")
        if found:
            ctx.findings.suggest(f"Add the new vhosts to /etc/hosts, then enumerate each one, e.g.: "
                                 f"hsearch {build_url(svc.scheme, found[0], port)} --web-only")
        else:
            ctx.ui.info(f"[web:{port}] no extra vhosts for {domain}")

    # -- optional scanners -------------------------------------------------
    def _nikto(self, ctx: ModuleContext, svc: Service, url: str, host_hdr: Optional[str]) -> None:
        nikto = ctx.tool("nikto", purpose=f"nikto on {svc.port}")
        if not nikto:
            return
        cmd = [nikto, "-h", url, "-nointeractive", "-maxtime", f"{min(ctx.config.tool_timeout, 900)}s"]
        if host_hdr:
            cmd += ["-vhost", host_hdr]
        with ctx.ui.status(f"[web:{svc.port}] nikto"):
            res = ctx.run(cmd, out=("web", f"nikto_{svc.port}.txt"))
        skip = ("+ Target", "+ Start Time", "+ End Time", "+ Server:", "+ SSL Info", "+ No CGI",
                "+ 1 host", "+ Scan terminated")
        hits = [ln[2:].strip() for ln in res.stdout.splitlines()
                if ln.startswith("+ ") and not ln.startswith(skip)]
        for h in hits[:10]:
            ctx.findings.add("nikto", h[:200], severity="low", port=svc.port)

    def _nuclei(self, ctx: ModuleContext, svc: Service, url: str, hdr_args: List[str]) -> None:
        nuclei = ctx.tool("nuclei", purpose=f"nuclei on {svc.port}")
        if not nuclei:
            return
        cmd = [nuclei, "-u", url, "-tags", "exposure,misconfig,default-login,panel", "-silent", "-nc",
               "-severity", "low,medium,high,critical"] + hdr_args
        with ctx.ui.status(f"[web:{svc.port}] nuclei"):
            res = ctx.run(cmd, out=("web", f"nuclei_{svc.port}.txt"))
        for line in res.stdout.splitlines():
            m = re.match(r"^\[([^\]]+)\]\s+\[[^\]]+\]\s+\[(\w+)\]\s+(\S+)", line)
            if m:
                sev = {"critical": "high", "high": "high", "medium": "medium"}.get(m.group(2).lower(), "low")
                ctx.findings.add("nuclei", f"{m.group(1)} - {m.group(3)}", severity=sev, port=svc.port)
