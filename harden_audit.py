#!/usr/bin/env python3
"""
harden_audit.py — HTTP security header & TLS configuration auditor.

Read-only, non-intrusive: makes a single HTTP(S) request per target and
inspects the response headers, cookies, and TLS handshake. Produces a
findings report with severity and copy-paste remediation snippets.

Usage:
    python3 harden_audit.py https://example.com
    python3 harden_audit.py -f targets.txt -o report.md
    python3 harden_audit.py https://example.com --json

Dependencies:
    pip install requests
"""

import argparse
import csv
import json
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse, urlsplit

try:
    import requests
except ImportError:
    print("This tool requires the 'requests' library: pip install requests", file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    check: str
    severity: str  # critical | high | medium | low | info
    description: str
    remediation: str
    nginx_snippet: str = ""
    apache_snippet: str = ""
    express_snippet: str = ""


@dataclass
class HopReport:
    url: str
    status_code: int
    findings: list = field(default_factory=list)
    headers_seen: dict = field(default_factory=dict)


@dataclass
class TargetReport:
    url: str
    timestamp: str
    reachable: bool = True
    error: str = ""
    findings: list = field(default_factory=list)
    tls_info: dict = field(default_factory=dict)
    headers_seen: dict = field(default_factory=dict)
    hops: list = field(default_factory=list)  # HopReport per redirect, in order

    def finding_keys(self) -> set:
        """Stable identity per finding, used for baseline diffing."""
        keys = set()
        for f in self.findings:
            keys.add((f.check, f.severity, f.description))
        for hop in self.hops:
            for f in hop.findings:
                keys.add((f"[hop:{hop.url}] {f.check}", f.severity, f.description))
        return keys


# --------------------------------------------------------------------------
# Weak TLS reference data (protocol versions / cipher substrings considered weak)
# --------------------------------------------------------------------------

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_SUBSTRINGS = ["RC4", "DES", "3DES", "MD5", "EXPORT", "NULL", "anon"]

# Cookies set by third-party CDN/WAF/bot-mitigation/analytics layers, not by the
# application itself. Flagging missing Secure/HttpOnly/SameSite on these is noise:
# the vendor controls how they're set, they're frequently intentionally
# JS-readable for client-side fingerprinting, and reporting them as app-level
# findings tends to come back Informative/N/A on a bounty program. Matched by
# exact name or by regex for the vendor's variable-suffix patterns.
KNOWN_THIRD_PARTY_COOKIES = {
    # Akamai Bot Manager / Akamai Edge
    "_abck", "bm_sz", "ak_bmsc", "bm_mi", "bm_sv", "bm_ss", "bm_so", "bm_lso",
    # Cloudflare
    "__cf_bm", "__cflb", "cf_clearance",
    # Google Analytics / Tag Manager
    "_ga", "_gid", "_gat", "_gcl_au",
    # DataDome
    "datadome",
    # PerimeterX / HUMAN
    "_px", "_px2", "_px3", "_pxhd",
    # reCAPTCHA
    "_grecaptcha",
}
KNOWN_THIRD_PARTY_COOKIE_PATTERNS = [
    re.compile(r"^_px\d*$"),
    re.compile(r"^bm_[a-z]{2}$"),
]


def is_known_third_party_cookie(name: str) -> bool:
    if name in KNOWN_THIRD_PARTY_COOKIES:
        return True
    return any(p.match(name) for p in KNOWN_THIRD_PARTY_COOKIE_PATTERNS)


# --------------------------------------------------------------------------
# Header checks
# --------------------------------------------------------------------------

def check_headers(headers: dict, scheme: str) -> list:
    findings = []
    # Normalize header lookup (case-insensitive)
    h = {k.lower(): v for k, v in headers.items()}

    # HSTS
    if scheme == "https":
        hsts = h.get("strict-transport-security")
        if not hsts:
            findings.append(Finding(
                check="Strict-Transport-Security",
                severity="high",
                description="HSTS header is missing. Browsers may be downgraded to HTTP via SSL-stripping attacks.",
                remediation="Add a Strict-Transport-Security header with a long max-age and includeSubDomains.",
                nginx_snippet='add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
                apache_snippet='Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
                express_snippet="app.use(helmet.hsts({ maxAge: 63072000, includeSubDomains: true, preload: true }));",
            ))
        elif "max-age" in hsts and _hsts_max_age(hsts) < 15552000:
            findings.append(Finding(
                check="Strict-Transport-Security",
                severity="low",
                description=f"HSTS max-age is present but short ({hsts}). Recommended minimum is 180 days (15552000s).",
                remediation="Increase max-age to at least 15552000 (ideally 63072000 for preload eligibility).",
                nginx_snippet='add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
                apache_snippet='Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
            ))

    # Content-Security-Policy
    if "content-security-policy" not in h:
        findings.append(Finding(
            check="Content-Security-Policy",
            severity="medium",
            description="No CSP header set. This increases the impact of any XSS vulnerability.",
            remediation="Define a CSP appropriate to the app's resource origins. Start restrictive and loosen as needed.",
            nginx_snippet="add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none';\" always;",
            apache_snippet="Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none';\"",
            express_snippet="app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"] } }));",
        ))

    # X-Content-Type-Options
    if h.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(Finding(
            check="X-Content-Type-Options",
            severity="low",
            description="Missing or incorrect X-Content-Type-Options header, allowing MIME-sniffing.",
            remediation="Set X-Content-Type-Options: nosniff.",
            nginx_snippet='add_header X-Content-Type-Options "nosniff" always;',
            apache_snippet='Header always set X-Content-Type-Options "nosniff"',
            express_snippet="app.use(helmet.noSniff());",
        ))

    # X-Frame-Options (legacy but still widely checked; CSP frame-ancestors is the modern equivalent)
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        findings.append(Finding(
            check="X-Frame-Options / frame-ancestors",
            severity="medium",
            description="No clickjacking protection found (no X-Frame-Options and no CSP frame-ancestors directive).",
            remediation="Add X-Frame-Options: DENY (or SAMEORIGIN) and/or a CSP frame-ancestors directive.",
            nginx_snippet='add_header X-Frame-Options "DENY" always;',
            apache_snippet='Header always set X-Frame-Options "DENY"',
            express_snippet="app.use(helmet.frameguard({ action: 'deny' }));",
        ))

    # Referrer-Policy
    if "referrer-policy" not in h:
        findings.append(Finding(
            check="Referrer-Policy",
            severity="low",
            description="No Referrer-Policy set; full URLs (possibly containing sensitive query params) may leak to third parties.",
            remediation="Set a conservative Referrer-Policy such as strict-origin-when-cross-origin.",
            nginx_snippet='add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
            apache_snippet='Header always set Referrer-Policy "strict-origin-when-cross-origin"',
            express_snippet="app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));",
        ))

    # Permissions-Policy
    if "permissions-policy" not in h:
        findings.append(Finding(
            check="Permissions-Policy",
            severity="info",
            description="No Permissions-Policy set; browser features (camera, mic, geolocation, etc.) default to broadly allowed.",
            remediation="Restrict powerful browser features not used by the app.",
            nginx_snippet='add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;',
            apache_snippet='Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"',
        ))

    # Server / X-Powered-By disclosure
    for leak_header in ("server", "x-powered-by"):
        if leak_header in h and h[leak_header]:
            findings.append(Finding(
                check=f"Information disclosure ({leak_header})",
                severity="info",
                description=f"'{leak_header}' header discloses: {h[leak_header]}",
                remediation=f"Suppress or genericize the {leak_header} header.",
                nginx_snippet="server_tokens off;",
                apache_snippet="ServerTokens Prod\nServerSignature Off",
                express_snippet="app.disable('x-powered-by');",
            ))

    return findings


def _hsts_max_age(value: str) -> int:
    try:
        for part in value.split(";"):
            part = part.strip()
            if part.lower().startswith("max-age"):
                return int(part.split("=")[1])
    except Exception:
        pass
    return 0


def check_cookies(response, flag_third_party: bool = False) -> list:
    findings = []

    # A response can carry multiple Set-Cookie headers (one per cookie); grab
    # all of them so each cookie's own flags are checked against its own raw
    # line, not whichever Set-Cookie line happened to be returned first.
    raw_lines = []
    if response.raw is not None:
        try:
            raw_lines = response.raw.headers.get_all("Set-Cookie") or []
        except AttributeError:
            # urllib3 HTTPHeaderDict uses getlist in some versions
            try:
                raw_lines = response.raw.headers.getlist("Set-Cookie") or []
            except AttributeError:
                single = response.raw.headers.get("Set-Cookie", "")
                raw_lines = [single] if single else []

    def raw_line_for(cookie_name: str) -> str:
        for line in raw_lines:
            if line.split("=", 1)[0].strip() == cookie_name:
                return line
        return ""

    for cookie in response.cookies:
        if not flag_third_party and is_known_third_party_cookie(cookie.name):
            continue

        flags_missing = []
        if not cookie.secure:
            flags_missing.append("Secure")
        raw = raw_line_for(cookie.name)
        if "httponly" not in raw.lower():
            flags_missing.append("HttpOnly")
        if "samesite" not in raw.lower():
            flags_missing.append("SameSite")

        if flags_missing:
            findings.append(Finding(
                check=f"Cookie flags ({cookie.name})",
                severity="medium",
                description=f"Cookie '{cookie.name}' is missing: {', '.join(flags_missing)}.",
                remediation="Set Secure, HttpOnly, and SameSite=Strict/Lax on session and sensitive cookies.",
                nginx_snippet="# Set at the application layer, not nginx, for Set-Cookie flags.",
                express_snippet="res.cookie('name', 'value', { secure: true, httpOnly: true, sameSite: 'strict' });",
            ))
    return findings


# --------------------------------------------------------------------------
# TLS checks
# --------------------------------------------------------------------------

def check_tls(hostname: str, port: int = 443) -> tuple:
    """Returns (tls_info_dict, findings_list)."""
    info = {}
    findings = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher_name, _cipher_defined_in, _bits = ssock.cipher()
                # ssock.cipher()[1] is the protocol the CIPHER SUITE was first
                # defined in (OpenSSL's SSL_CIPHER_get_version()), not the
                # protocol this connection actually negotiated. Legacy ciphers
                # like AES256-SHA were defined back in SSLv3's table, so that
                # field reports "SSLv3" even on a connection that actually
                # negotiated TLS 1.0-1.2 with that cipher. ssock.version() is
                # the real negotiated protocol for this connection.
                protocol = ssock.version()
                info["protocol"] = protocol
                info["cipher"] = cipher_name
                info["cert_subject"] = dict(x[0] for x in cert.get("subject", []))
                info["cert_not_after"] = cert.get("notAfter")

                if protocol in WEAK_PROTOCOLS:
                    findings.append(Finding(
                        check="TLS protocol version",
                        severity="critical",
                        description=f"Server negotiated weak protocol: {protocol}.",
                        remediation="Disable all protocols below TLS 1.2 (ideally require TLS 1.3).",
                        nginx_snippet="ssl_protocols TLSv1.2 TLSv1.3;",
                        apache_snippet="SSLProtocol -all +TLSv1.2 +TLSv1.3",
                    ))

                if any(weak in cipher_name for weak in WEAK_CIPHER_SUBSTRINGS):
                    findings.append(Finding(
                        check="TLS cipher suite",
                        severity="high",
                        description=f"Weak cipher negotiated: {cipher_name}.",
                        remediation="Restrict to modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305).",
                        nginx_snippet="ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';",
                        apache_snippet="SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305",
                    ))

                # Cert expiry
                try:
                    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                    not_after = not_after.replace(tzinfo=timezone.utc)
                    days_left = (not_after - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(Finding(
                            check="Certificate expiry",
                            severity="critical",
                            description="TLS certificate has already expired.",
                            remediation="Renew the certificate immediately.",
                        ))
                    elif days_left < 14:
                        findings.append(Finding(
                            check="Certificate expiry",
                            severity="high",
                            description=f"TLS certificate expires in {days_left} days.",
                            remediation="Renew the certificate; consider automated renewal (e.g. certbot/ACME).",
                        ))
                except Exception:
                    pass

    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            check="Certificate validation",
            severity="critical",
            description=f"Certificate validation failed: {e}",
            remediation="Install a valid certificate chain from a trusted CA.",
        ))
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        findings.append(Finding(
            check="TLS connection",
            severity="info",
            description=f"Could not establish TLS connection on port {port}: {e}",
            remediation="Verify the host is reachable and listening on the expected port.",
        ))

    return info, findings


# --------------------------------------------------------------------------
# Scope file loading (HackerOne-style asset CSV export)
# --------------------------------------------------------------------------

def load_scope_csv(path: str, include_ineligible: bool = False) -> list:
    """
    Parses a HackerOne-style scope export (columns: identifier, asset_type,
    eligible_for_submission, ...) and returns the list of hostnames that are
    safe to target: asset_type == URL and eligible_for_submission == true,
    unless include_ineligible is set.

    Returns a list of (hostname, row_dict) tuples so callers can still inspect
    severity requirements etc. if needed.
    """
    in_scope = []
    skipped = []
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        required = {"identifier", "asset_type", "eligible_for_submission"}
        if not required.issubset(set(reader.fieldnames or [])):
            raise ValueError(f"Scope CSV is missing expected columns {required}; "
                              f"found {reader.fieldnames}")
        for row in reader:
            is_url = row.get("asset_type", "").strip().upper() == "URL"
            is_eligible = row.get("eligible_for_submission", "").strip().lower() == "true"
            if is_url and (is_eligible or include_ineligible):
                in_scope.append((row["identifier"].strip(), row))
            else:
                skipped.append(row["identifier"].strip())
    return in_scope, skipped


def reorder_by_priority(targets: list, patterns: list) -> list:
    """
    Moves targets matching an earlier pattern ahead of targets matching a
    later pattern, which are ahead of everything unmatched. Order within each
    priority bucket, and among unmatched targets, is preserved (stable).
    Matching is done against the hostname only (strips scheme/path) so it
    works whether targets came in as bare hostnames or full URLs.
    """
    compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
    buckets = [[] for _ in compiled]
    unmatched = []

    for t in targets:
        hostname = urlparse(t if "://" in t else "https://" + t).hostname or t
        placed = False
        for i, rx in enumerate(compiled):
            if rx.search(hostname):
                buckets[i].append(t)
                placed = True
                break  # first matching pattern wins, don't double-place
        if not placed:
            unmatched.append(t)

    ordered = []
    for b in buckets:
        ordered.extend(b)
    ordered.extend(unmatched)
    return ordered


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------

def scope_key(url: str) -> tuple:
    parsed = urlsplit(url)
    port = parsed.port
    if port is None:
        port = {"http": 80, "https": 443}.get(parsed.scheme)
    return (parsed.scheme, parsed.hostname, port), parsed.path or "/", parsed.query


def redirect_scope(targets: list) -> set:
    scope = set()
    for target in targets:
        url = target if "://" in target else "https://" + target
        try:
            prepared = requests.Request("GET", url).prepare()
            scope.add(scope_key(prepared.url))
        except (ValueError, requests.RequestException):
            continue
    return scope


def url_in_scope(url: str, scope: set) -> bool:
    origin, path, query = scope_key(url)
    return (origin, "/", "") in scope or (origin, path, query) in scope


def audit_target(url: str, timeout: int = 10, follow_redirects: bool = True,
                  flag_third_party_cookies: bool = False, scope: set | None = None) -> TargetReport:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    report = TargetReport(url=url, timestamp=datetime.now(timezone.utc).isoformat())

    blocked_redirect = False
    chain = []
    try:
        if scope is not None:
            initial = requests.Request("GET", url).prepare()
            if not url_in_scope(initial.url, scope):
                report.reachable = False
                report.error = "Starting URL is outside the CSV scope. The request was skipped."
                return report
        if scope is None or not follow_redirects:
            resp = requests.get(url, timeout=timeout, allow_redirects=follow_redirects)
            chain.extend(resp.history)
        else:
            with requests.Session() as session:
                resp = session.get(url, timeout=timeout, allow_redirects=False)
                while resp.next is not None:
                    next_request = resp.next
                    if not url_in_scope(next_request.url, scope):
                        blocked_redirect = True
                        break
                    if len(chain) >= session.max_redirects:
                        raise requests.TooManyRedirects("Exceeded the redirect limit", response=resp)
                    chain.append(resp)
                    settings = session.merge_environment_settings(next_request.url, {}, None, None, None)
                    resp = session.send(next_request, timeout=timeout, allow_redirects=False, **settings)
    except (ValueError, requests.RequestException) as e:
        report.reachable = False
        report.error = str(e)
        return report

    chain.append(resp)
    for i, hop_resp in enumerate(chain):
        hop_parsed = urlparse(hop_resp.url)
        hop_findings = check_headers(hop_resp.headers, hop_parsed.scheme)
        hop_findings.extend(check_cookies(hop_resp, flag_third_party=flag_third_party_cookies))

        # A 30x hop that doesn't itself carry HSTS is a common finding on the
        # initial http:// -> https:// jump, so flag it specifically.
        if hop_resp.is_redirect and hop_parsed.scheme == "http":
            hop_findings.insert(0, Finding(
                check="Plaintext redirect hop",
                severity="medium",
                description=f"Hop {i+1} ({hop_resp.url}) is served over plain HTTP before redirecting. "
                             f"This hop is interceptible/modifiable in transit (SSL-stripping window).",
                remediation="Serve the redirect itself over HTTPS where possible, or ensure HSTS preload "
                             "covers this host so browsers never make the plaintext request at all.",
            ))

        if i == len(chain) - 1:
            # Final hop — this is the "main" result, kept at top level for backward compatibility.
            report.headers_seen = dict(hop_resp.headers)
            report.findings.extend(hop_findings)
        else:
            report.hops.append(HopReport(
                url=hop_resp.url,
                status_code=hop_resp.status_code,
                findings=hop_findings,
                headers_seen=dict(hop_resp.headers),
            ))

    if blocked_redirect:
        report.findings.append(Finding(
            check="Redirect outside CSV scope",
            severity="info",
            description="The last response redirected to a URL outside the CSV scope. "
                        "The destination was skipped.",
            remediation="Review the approved scope before auditing the destination.",
        ))

    final_parsed = urlparse(resp.url)
    if final_parsed.scheme == "https":
        port = final_parsed.port or 443
        tls_info, tls_findings = check_tls(final_parsed.hostname, port)
        report.tls_info = tls_info
        report.findings.extend(tls_findings)

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    for hop in report.hops:
        hop.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return report


# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

def _render_finding_block(f: Finding, lines: list):
    lines.append(f"### [{f.severity.upper()}] {f.check}")
    lines.append(f"- **Issue**: {f.description}")
    lines.append(f"- **Fix**: {f.remediation}")
    if f.nginx_snippet:
        lines.append(f"- **nginx**:\n```\n{f.nginx_snippet}\n```")
    if f.apache_snippet:
        lines.append(f"- **Apache**:\n```\n{f.apache_snippet}\n```")
    if f.express_snippet:
        lines.append(f"- **Express/Node**:\n```js\n{f.express_snippet}\n```")
    lines.append("")


def render_markdown(reports: list, baseline_diff: dict = None) -> str:
    lines = ["# Security Header & TLS Audit Report", ""]
    lines.append(f"_Generated: {datetime.now(timezone.utc).isoformat()}_")
    if baseline_diff is not None:
        lines.append("_Showing only NEW or CHANGED findings vs. baseline._")
    lines.append("")

    for r in reports:
        lines.append(f"## {r.url}")
        if not r.reachable:
            lines.append(f"- **Unreachable**: {r.error}")
            lines.append("")
            continue

        if len(r.hops) > 0:
            chain_desc = " -> ".join([h.url for h in r.hops] + [r.url])
            lines.append(f"- Redirect chain ({len(r.hops) + 1} hop(s)): `{chain_desc}`")

        if r.tls_info:
            lines.append(f"- TLS protocol: `{r.tls_info.get('protocol', 'n/a')}`")
            lines.append(f"- Cipher: `{r.tls_info.get('cipher', 'n/a')}`")
            lines.append(f"- Cert expires: `{r.tls_info.get('cert_not_after', 'n/a')}`")
        lines.append("")

        allowed_keys = baseline_diff.get(r.url) if baseline_diff is not None else None

        shown_any = False
        for hop in r.hops:
            hop_findings = hop.findings
            if allowed_keys is not None:
                hop_findings = [f for f in hop_findings
                                 if (f"[hop:{hop.url}] {f.check}", f.severity, f.description) in allowed_keys]
            if hop_findings:
                lines.append(f"**Hop: {hop.url} (HTTP {hop.status_code})**")
                lines.append("")
                for f in hop_findings:
                    _render_finding_block(f, lines)
                    shown_any = True

        final_findings = r.findings
        if allowed_keys is not None:
            final_findings = [f for f in final_findings
                               if (f.check, f.severity, f.description) in allowed_keys]

        if final_findings:
            lines.append(f"**Final response — {len(final_findings)} finding(s)**")
            lines.append("")
            for f in final_findings:
                _render_finding_block(f, lines)
                shown_any = True

        if not shown_any:
            msg = "No new findings vs. baseline. ✅" if baseline_diff is not None else "No issues found. ✅"
            lines.append(msg)
            lines.append("")

    return "\n".join(lines)


def _report_to_dict(r: TargetReport) -> dict:
    d = {
        "url": r.url,
        "timestamp": r.timestamp,
        "reachable": r.reachable,
        "error": r.error,
        "tls_info": r.tls_info,
        "headers_seen": r.headers_seen,
        "findings": [f.__dict__ for f in r.findings],
        "hops": [
            {
                "url": h.url,
                "status_code": h.status_code,
                "headers_seen": h.headers_seen,
                "findings": [f.__dict__ for f in h.findings],
            }
            for h in r.hops
        ],
    }
    return d


def render_json(reports: list) -> str:
    return json.dumps([_report_to_dict(r) for r in reports], indent=2)


def save_baseline(reports: list, path: str):
    with open(path, "w") as fh:
        json.dump([_report_to_dict(r) for r in reports], fh, indent=2)


def load_baseline(path: str) -> dict:
    """Returns {url: set of finding-keys} from a previously saved JSON report."""
    with open(path) as fh:
        data = json.load(fh)
    baseline = {}
    for entry in data:
        keys = set()
        for f in entry.get("findings", []):
            keys.add((f["check"], f["severity"], f["description"]))
        for hop in entry.get("hops", []):
            for f in hop.get("findings", []):
                keys.add((f"[hop:{hop['url']}] {f['check']}", f["severity"], f["description"]))
        baseline[entry["url"]] = keys
    return baseline


def diff_against_baseline(reports: list, baseline: dict) -> dict:
    """
    Returns {url: set of finding-keys that are NEW or CHANGED vs baseline}
    i.e. present now but not in the baseline set for that URL.
    """
    diff = {}
    for r in reports:
        current_keys = r.finding_keys()
        old_keys = baseline.get(r.url, set())
        diff[r.url] = current_keys - old_keys
    return diff


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="HTTP security header & TLS auditor (read-only).")
    parser.add_argument("targets", nargs="*", help="One or more URLs/hostnames to audit.")
    parser.add_argument("-f", "--file", help="File with one target per line.")
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout.")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown.")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds.")
    parser.add_argument("--no-follow-redirects", action="store_true",
                         help="Only audit the first response; don't follow/inspect redirect hops.")
    parser.add_argument("--flag-third-party-cookies", action="store_true",
                         help="Also flag cookie-flag issues on known third-party CDN/WAF/bot-mitigation "
                              "cookies (Akamai _abck/bm_*, Cloudflare __cf_bm, PerimeterX, DataDome, GA, "
                              "etc.). Off by default since the vendor, not the app, controls these.")
    parser.add_argument("--baseline", help="Path to a previous --save-baseline JSON file. "
                                            "Only new/changed findings vs. this baseline are shown.")
    parser.add_argument("--save-baseline", help="Path to write this scan's results as a baseline "
                                                 "for future --baseline comparisons.")
    parser.add_argument("--scope-csv", help="A HackerOne-style scope export CSV (columns: identifier, "
                                             "asset_type, eligible_for_submission, ...). Only rows with "
                                             "asset_type=URL and eligible_for_submission=true are scanned; "
                                             "everything else is skipped and listed on stderr. "
                                             "Starting URLs and redirect destinations must be within this scope.")
    parser.add_argument("--include-ineligible", action="store_true",
                         help="With --scope-csv, also include URL rows marked eligible_for_submission=false. "
                              "Off by default — those rows are typically excluded from the program on purpose.")
    parser.add_argument("--delay", type=float, default=1.0,
                         help="Seconds to sleep between targets (default: 1.0). Keep this conservative on "
                              "any shared/production program scope.")
    parser.add_argument("--limit", type=int, help="Only scan the first N targets. Useful for a first dry run "
                                                    "against a large scope before scanning everything.")
    parser.add_argument("--priority-pattern", action="append", default=[],
                         help="Regex (case-insensitive) matched against each target hostname; matching "
                              "targets are moved to the front of the queue, in the order their pattern was "
                              "given. Repeatable: first --priority-pattern given = highest priority. "
                              "E.g. --priority-pattern 'auth|identity|login' --priority-pattern 'payment'")
    args = parser.parse_args()

    targets = list(args.targets)
    if args.file:
        with open(args.file) as fh:
            targets.extend(line.strip() for line in fh if line.strip() and not line.startswith("#"))

    scope = None
    if args.scope_csv:
        in_scope, skipped = load_scope_csv(args.scope_csv, include_ineligible=args.include_ineligible)
        scoped_targets = [host for host, _row in in_scope]
        scope = redirect_scope(scoped_targets)
        targets.extend(scoped_targets)
        print(f"[*] Scope CSV: {len(in_scope)} in-scope URL target(s), "
              f"{len(skipped)} skipped (non-URL or not eligible_for_submission)", file=sys.stderr)
        if skipped:
            print(f"[*] Skipped (first 10): {skipped[:10]}", file=sys.stderr)

    if not targets:
        parser.error("No targets provided. Pass URLs as arguments, via -f/--file, or via --scope-csv.")

    if args.priority_pattern:
        targets = reorder_by_priority(targets, args.priority_pattern)
        print(f"[*] Reordered by {len(args.priority_pattern)} priority pattern(s)", file=sys.stderr)

    if args.limit:
        targets = targets[:args.limit]
        print(f"[*] --limit applied: scanning first {len(targets)} target(s)", file=sys.stderr)

    reports = []
    for i, t in enumerate(targets):
        print(f"[*] ({i+1}/{len(targets)}) Auditing {t} ...", file=sys.stderr)
        reports.append(audit_target(t, timeout=args.timeout, follow_redirects=not args.no_follow_redirects,
                                     flag_third_party_cookies=args.flag_third_party_cookies, scope=scope))
        if args.delay and i < len(targets) - 1:
            time.sleep(args.delay)

    baseline_diff = None
    if args.baseline:
        baseline = load_baseline(args.baseline)
        baseline_diff = diff_against_baseline(reports, baseline)

    if args.save_baseline:
        save_baseline(reports, args.save_baseline)
        print(f"[*] Baseline saved to {args.save_baseline}", file=sys.stderr)

    output = render_json(reports) if args.json else render_markdown(reports, baseline_diff=baseline_diff)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(output)
        print(f"[*] Report written to {args.output}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()
