"""Domain reconnaissance scanner service.

Integrates subfinder, nmap, dig, and Python-based checks for comprehensive
domain scanning including subdomains, ports, DNS, headers, SSL, and tech detection.
"""

import json
import logging
import re
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests

from services.cache_manager import cache

logger = logging.getLogger(__name__)

SCAN_CACHE_TTL = 600  # 10 minutes


def _run_cmd(cmd, timeout=120):
    """Run a shell command and return stdout."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str)
        )
        return result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        logger.warning(f"Command timed out: {cmd}")
        return "", "timeout"
    except Exception as e:
        logger.error(f"Command error: {e}")
        return "", str(e)


def _clean_domain(domain):
    """Normalize domain input — strip protocol, wildcards, trailing slashes."""
    domain = domain.strip().lower()
    domain = re.sub(r'^https?://', '', domain)
    domain = re.sub(r'^\*\.', '', domain)
    domain = domain.rstrip('/')
    domain = domain.split('/')[0]
    domain = domain.split(':')[0]
    return domain


# ──────────────────────────────────────────────────────────
# Subdomain Enumeration
# ──────────────────────────────────────────────────────────

def enumerate_subdomains(domain):
    """Enumerate subdomains using subfinder + crt.sh."""
    domain = _clean_domain(domain)
    cache_key = f"scan:subdomains:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    subdomains = set()
    sources_used = []

    # 1. subfinder
    try:
        logger.info(f"Running subfinder for {domain}")
        stdout, stderr = _run_cmd(["subfinder", "-d", domain, "-silent", "-timeout", "30"], timeout=60)
        if stdout:
            found = [s.strip() for s in stdout.splitlines() if s.strip()]
            subdomains.update(found)
            sources_used.append(f"subfinder ({len(found)})")
    except Exception as e:
        logger.error(f"subfinder error: {e}")

    # 2. crt.sh (Certificate Transparency)
    try:
        logger.info(f"Querying crt.sh for {domain}")
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=20,
            headers={"User-Agent": "ThreatLens/1.0"}
        )
        if resp.status_code == 200:
            crt_data = resp.json()
            for entry in crt_data:
                name = entry.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().lower()
                    if n and not n.startswith("*") and domain in n:
                        subdomains.add(n)
            sources_used.append(f"crt.sh ({len(crt_data)} certs)")
    except Exception as e:
        logger.error(f"crt.sh error: {e}")

    # Resolve IPs for each subdomain (batch, limited)
    resolved = []
    for sub in sorted(subdomains)[:100]:  # Limit to 100
        ip = None
        try:
            ip = socket.gethostbyname(sub)
        except socket.gaierror:
            pass
        resolved.append({"subdomain": sub, "ip": ip, "alive": ip is not None})

    result = {
        "domain": domain,
        "total": len(resolved),
        "alive": sum(1 for r in resolved if r["alive"]),
        "subdomains": resolved,
        "sources": sources_used,
        "timestamp": time.time(),
    }

    cache.set(cache_key, result, SCAN_CACHE_TTL)
    logger.info(f"Found {len(resolved)} subdomains for {domain} ({sum(1 for r in resolved if r['alive'])} alive)")
    return result


# ──────────────────────────────────────────────────────────
# Port Scanning
# ──────────────────────────────────────────────────────────

def scan_ports(domain, ports="--top-ports 50"):
    """Scan ports using nmap."""
    domain = _clean_domain(domain)
    cache_key = f"scan:ports:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    logger.info(f"Running nmap port scan on {domain}")
    stdout, stderr = _run_cmd(
        f"nmap -sT {ports} --open -T4 --max-retries 1 --host-timeout 30s -oG - {domain}",
        timeout=90
    )

    open_ports = []
    if stdout:
        for line in stdout.splitlines():
            if "/open/" in line:
                port_matches = re.findall(r'(\d+)/open/(\w+)//([^/]*)', line)
                for port, proto, service in port_matches:
                    open_ports.append({
                        "port": int(port),
                        "protocol": proto,
                        "service": service.strip() or "unknown",
                    })

    result = {
        "domain": domain,
        "totalOpen": len(open_ports),
        "ports": sorted(open_ports, key=lambda x: x["port"]),
        "scanType": ports,
        "timestamp": time.time(),
    }

    cache.set(cache_key, result, SCAN_CACHE_TTL)
    logger.info(f"Found {len(open_ports)} open ports on {domain}")
    return result


# ──────────────────────────────────────────────────────────
# DNS Records
# ──────────────────────────────────────────────────────────

def lookup_dns(domain):
    """Lookup DNS records using dnspython."""
    domain = _clean_domain(domain)
    cache_key = f"scan:dns:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    logger.info(f"DNS lookup for {domain}")
    records = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            entries = []
            for rdata in answers:
                if rtype == "MX":
                    entries.append({"priority": rdata.preference, "value": str(rdata.exchange)})
                elif rtype == "SOA":
                    entries.append({
                        "mname": str(rdata.mname),
                        "rname": str(rdata.rname),
                        "serial": rdata.serial,
                    })
                else:
                    entries.append(str(rdata))
            if entries:
                records[rtype] = entries
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            pass
        except Exception as e:
            logger.debug(f"DNS {rtype} lookup failed for {domain}: {e}")

    result = {
        "domain": domain,
        "records": records,
        "totalTypes": len(records),
        "timestamp": time.time(),
    }

    cache.set(cache_key, result, SCAN_CACHE_TTL)
    return result


# ──────────────────────────────────────────────────────────
# HTTP Security Headers
# ──────────────────────────────────────────────────────────

SECURITY_HEADERS = {
    "Strict-Transport-Security": {"severity": "HIGH", "desc": "HSTS not set — vulnerable to downgrade attacks"},
    "Content-Security-Policy": {"severity": "HIGH", "desc": "CSP missing — vulnerable to XSS attacks"},
    "X-Frame-Options": {"severity": "MEDIUM", "desc": "Clickjacking protection missing"},
    "X-Content-Type-Options": {"severity": "MEDIUM", "desc": "MIME-type sniffing protection missing"},
    "X-XSS-Protection": {"severity": "LOW", "desc": "Legacy XSS protection header missing"},
    "Referrer-Policy": {"severity": "LOW", "desc": "Referrer policy not configured"},
    "Permissions-Policy": {"severity": "MEDIUM", "desc": "Permissions policy not set"},
    "Cross-Origin-Opener-Policy": {"severity": "LOW", "desc": "COOP not configured"},
    "Cross-Origin-Resource-Policy": {"severity": "LOW", "desc": "CORP not configured"},
}

def check_headers(domain):
    """Check HTTP security headers."""
    domain = _clean_domain(domain)
    cache_key = f"scan:headers:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    logger.info(f"Checking HTTP headers for {domain}")

    url = f"https://{domain}"
    try:
        resp = requests.get(url, timeout=15, allow_redirects=True,
                          headers={"User-Agent": "ThreatLens/1.0"}, verify=False)
    except requests.exceptions.SSLError:
        try:
            url = f"http://{domain}"
            resp = requests.get(url, timeout=15, allow_redirects=True,
                              headers={"User-Agent": "ThreatLens/1.0"})
        except Exception as e:
            return {"domain": domain, "error": str(e)}
    except Exception as e:
        return {"domain": domain, "error": str(e)}

    headers = dict(resp.headers)
    present = []
    missing = []

    for header, info in SECURITY_HEADERS.items():
        if header.lower() in {k.lower(): k for k in headers}:
            actual_key = next(k for k in headers if k.lower() == header.lower())
            present.append({
                "header": header,
                "value": headers[actual_key],
                "status": "present",
            })
        else:
            missing.append({
                "header": header,
                "severity": info["severity"],
                "description": info["desc"],
                "status": "missing",
            })

    # Check for info-leaking headers
    leaking = []
    leak_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
    for lh in leak_headers:
        lh_lower = lh.lower()
        for k, v in headers.items():
            if k.lower() == lh_lower:
                leaking.append({"header": k, "value": v})

    # Calculate score
    total = len(SECURITY_HEADERS)
    score = round((len(present) / total) * 100) if total > 0 else 0
    grade = "A+" if score >= 90 else "A" if score >= 80 else "B" if score >= 60 else "C" if score >= 40 else "D" if score >= 20 else "F"

    result = {
        "domain": domain,
        "url": str(resp.url),
        "statusCode": resp.status_code,
        "present": present,
        "missing": missing,
        "leaking": leaking,
        "score": score,
        "grade": grade,
        "totalChecked": total,
        "timestamp": time.time(),
    }

    cache.set(cache_key, result, SCAN_CACHE_TTL)
    return result


# ──────────────────────────────────────────────────────────
# SSL/TLS Analysis
# ──────────────────────────────────────────────────────────

def check_ssl(domain):
    """Analyze SSL/TLS certificate."""
    domain = _clean_domain(domain)
    cache_key = f"scan:ssl:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    logger.info(f"Checking SSL for {domain}")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()

        # Parse cert
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_before = cert.get("notBefore", "")
        not_after = cert.get("notAfter", "")

        # SANs
        sans = []
        for san_type, san_value in cert.get("subjectAltName", []):
            sans.append(san_value)

        # Days until expiry
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
        except:
            days_left = -1

        result = {
            "domain": domain,
            "valid": True,
            "subject": subject.get("commonName", ""),
            "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
            "notBefore": not_before,
            "notAfter": not_after,
            "daysUntilExpiry": days_left,
            "expired": days_left < 0,
            "protocol": protocol,
            "cipher": cipher[0] if cipher else "",
            "cipherBits": cipher[2] if cipher and len(cipher) > 2 else 0,
            "sans": sans[:20],
            "serialNumber": cert.get("serialNumber", ""),
            "timestamp": time.time(),
        }

    except ssl.SSLCertVerificationError as e:
        result = {"domain": domain, "valid": False, "error": f"SSL verification failed: {e}", "timestamp": time.time()}
    except Exception as e:
        result = {"domain": domain, "valid": False, "error": str(e), "timestamp": time.time()}

    cache.set(cache_key, result, SCAN_CACHE_TTL)
    return result


# ──────────────────────────────────────────────────────────
# Technology Detection
# ──────────────────────────────────────────────────────────

def detect_tech(domain):
    """Detect technologies from HTTP response headers and body."""
    domain = _clean_domain(domain)

    try:
        resp = requests.get(f"https://{domain}", timeout=15, allow_redirects=True,
                          headers={"User-Agent": "ThreatLens/1.0"}, verify=False)
    except:
        try:
            resp = requests.get(f"http://{domain}", timeout=15, allow_redirects=True,
                              headers={"User-Agent": "ThreatLens/1.0"})
        except Exception as e:
            return {"domain": domain, "technologies": [], "error": str(e)}

    techs = []
    headers = {k.lower(): v for k, v in resp.headers.items()}
    body = resp.text[:50000].lower()

    # Server
    if "server" in headers:
        techs.append({"name": headers["server"], "category": "Web Server", "source": "header"})

    # X-Powered-By
    if "x-powered-by" in headers:
        techs.append({"name": headers["x-powered-by"], "category": "Framework", "source": "header"})

    # Body-based detection
    signatures = [
        ("wordpress", "WordPress", "CMS"), ("wp-content", "WordPress", "CMS"),
        ("joomla", "Joomla", "CMS"), ("drupal", "Drupal", "CMS"),
        ("react", "React", "JS Framework"), ("angular", "Angular", "JS Framework"),
        ("vue.js", "Vue.js", "JS Framework"), ("next.js", "Next.js", "Framework"),
        ("jquery", "jQuery", "JS Library"), ("bootstrap", "Bootstrap", "CSS Framework"),
        ("laravel", "Laravel", "PHP Framework"), ("django", "Django", "Python Framework"),
        ("flask", "Flask", "Python Framework"), ("express", "Express", "Node.js Framework"),
        ("cloudflare", "Cloudflare", "CDN/WAF"), ("akamai", "Akamai", "CDN"),
        ("aws", "AWS", "Cloud"), ("google", "Google Cloud", "Cloud"),
        ("shopify", "Shopify", "E-commerce"), ("woocommerce", "WooCommerce", "E-commerce"),
    ]
    seen = set()
    for sig, name, cat in signatures:
        if sig in body and name not in seen:
            techs.append({"name": name, "category": cat, "source": "body"})
            seen.add(name)

    return {"domain": domain, "technologies": techs, "totalDetected": len(techs)}


# ──────────────────────────────────────────────────────────
# Full Scan
# ──────────────────────────────────────────────────────────

def full_scan(domain):
    """Run all scan modules and return combined results."""
    domain = _clean_domain(domain)
    logger.info(f"Starting full scan for {domain}")
    start = time.time()

    results = {
        "domain": domain,
        "scanStarted": datetime.now(timezone.utc).isoformat(),
        "subdomains": enumerate_subdomains(domain),
        "ports": scan_ports(domain),
        "dns": lookup_dns(domain),
        "headers": check_headers(domain),
        "ssl": check_ssl(domain),
        "technologies": detect_tech(domain),
        "scanDuration": round(time.time() - start, 2),
    }

    logger.info(f"Full scan completed for {domain} in {results['scanDuration']}s")
    return results
