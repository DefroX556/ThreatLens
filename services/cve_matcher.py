"""CVE Matcher Service — matches detected technologies against NVD CVEs.

Workflow:
1. WhatWeb scans domain for detailed tech+version fingerprints
2. Each detected tech is queried against NVD API
3. Results are cross-referenced with CISA KEV
4. Matched CVEs are returned with severity, exploitability, and remediation context
"""

import json
import logging
import re
import subprocess
import time

import requests

from config import NVD_BASE_URL, NVD_REQUEST_TIMEOUT, CVE_CACHE_TTL
from services.cache_manager import cache
from services.nvd_service import _build_headers, _rate_limit, _transform_cve
from services.kev_service import enrich_cves_with_kev

logger = logging.getLogger(__name__)

SCAN_CACHE_TTL = 600  # 10 minutes


# ──────────────────────────────────────────────────────────
# WhatWeb Deep Technology Detection
# ──────────────────────────────────────────────────────────

def whatweb_scan(domain):
    """Run WhatWeb for deep technology + version fingerprinting.

    Returns list of dicts: [{name, version, category}, ...]
    """
    cache_key = f"whatweb:{domain}"
    cached = cache.get(cache_key)
    if cached:
        return cached

    logger.info(f"Running WhatWeb scan on {domain}")
    try:
        result = subprocess.run(
            ["whatweb", "--color=never", "--log-json=-", f"https://{domain}"],
            capture_output=True, text=True, timeout=45,
        )
        stdout = result.stdout.strip()

        # Fallback to HTTP if HTTPS fails
        if not stdout or result.returncode != 0:
            result = subprocess.run(
                ["whatweb", "--color=never", "--log-json=-", f"http://{domain}"],
                capture_output=True, text=True, timeout=45,
            )
            stdout = result.stdout.strip()

    except subprocess.TimeoutExpired:
        logger.warning(f"WhatWeb timed out for {domain}")
        return []
    except Exception as e:
        logger.error(f"WhatWeb error: {e}")
        return []

    if not stdout:
        return []

    technologies = []
    seen = set()

    try:
        # WhatWeb JSON output can have multiple objects per line
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            plugins = data.get("plugins", {})
            for plugin_name, plugin_data in plugins.items():
                # Skip generic/meta plugins
                if plugin_name in ("Title", "IP", "Country", "HTTPServer", "RedirectLocation",
                                   "UncommonHeaders", "Cookies", "X-Frame-Options",
                                   "Strict-Transport-Security", "Content-Security-Policy",
                                   "X-XSS-Protection", "X-Content-Type-Options",
                                   "Meta-Refresh-Redirect", "HTML5", "Script", "PasswordField",
                                   "Frame", "Email"):
                    continue

                version_list = plugin_data.get("version", [])
                version = version_list[0] if version_list else ""
                string_list = plugin_data.get("string", [])

                # Categorize
                category = _categorize_tech(plugin_name)

                key = f"{plugin_name}:{version}"
                if key not in seen:
                    seen.add(key)
                    technologies.append({
                        "name": plugin_name,
                        "version": version,
                        "category": category,
                        "extra": string_list[:3] if string_list else [],
                        "searchTerm": _build_search_term(plugin_name, version),
                    })

    except Exception as e:
        logger.error(f"WhatWeb parse error: {e}")

    # Also extract from HTTPServer and X-Powered-By
    try:
        for line in stdout.splitlines():
            try:
                data = json.loads(line)
            except:
                continue
            plugins = data.get("plugins", {})

            # HTTPServer: e.g. "nginx/1.21.3"
            if "HTTPServer" in plugins:
                for sv in plugins["HTTPServer"].get("string", []):
                    name, ver = _parse_server_string(sv)
                    if name:
                        key = f"HTTPServer:{name}:{ver}"
                        if key not in seen:
                            seen.add(key)
                            technologies.append({
                                "name": name, "version": ver,
                                "category": "Web Server",
                                "extra": [sv],
                                "searchTerm": _build_search_term(name, ver),
                            })

            # X-Powered-By
            if "X-Powered-By" in plugins:
                for pb in plugins["X-Powered-By"].get("string", []):
                    name, ver = _parse_server_string(pb)
                    if name:
                        key = f"PoweredBy:{name}:{ver}"
                        if key not in seen:
                            seen.add(key)
                            technologies.append({
                                "name": name, "version": ver,
                                "category": "Runtime",
                                "extra": [pb],
                                "searchTerm": _build_search_term(name, ver),
                            })
    except Exception as e:
        logger.debug(f"Server header parse error: {e}")

    cache.set(cache_key, technologies, SCAN_CACHE_TTL)
    logger.info(f"WhatWeb detected {len(technologies)} technologies for {domain}")
    return technologies


def _parse_server_string(server_str):
    """Parse 'nginx/1.21.3' or 'PHP/8.1.2' into (name, version)."""
    server_str = server_str.strip()
    match = re.match(r'^([a-zA-Z][a-zA-Z0-9_.+-]*)\s*/?\s*([0-9][0-9.]*\S*)?', server_str)
    if match:
        return match.group(1), match.group(2) or ""
    # Try without slash
    parts = server_str.split()
    if parts:
        return parts[0], parts[1] if len(parts) > 1 else ""
    return None, ""


def _categorize_tech(name):
    """Categorize a technology by its plugin name."""
    name_lower = name.lower()
    categories = {
        "web server": ["apache", "nginx", "iis", "lighttpd", "caddy", "litespeed", "openresty"],
        "CMS": ["wordpress", "joomla", "drupal", "magento", "shopify", "squarespace", "wix", "ghost", "strapi"],
        "Framework": ["laravel", "django", "flask", "express", "rails", "spring", "symfony", "codeigniter", "nextjs", "nuxt", "react", "angular", "vue", "svelte"],
        "Language": ["php", "python", "java", "ruby", "node", "asp", "perl"],
        "JavaScript": ["jquery", "bootstrap", "modernizr", "backbone", "ember", "lodash", "underscore", "moment"],
        "CDN/WAF": ["cloudflare", "akamai", "fastly", "incapsula", "sucuri", "aws", "azure"],
        "Database": ["mysql", "postgresql", "mongodb", "redis", "elasticsearch", "mariadb"],
        "OS": ["ubuntu", "debian", "centos", "fedora", "windows", "freebsd"],
        "E-commerce": ["woocommerce", "prestashop", "opencart", "magento"],
    }
    for cat, keywords in categories.items():
        if any(kw in name_lower for kw in keywords):
            return cat
    return "Technology"


def _build_search_term(name, version):
    """Build an NVD search term from tech name and version."""
    # Clean up common name variations
    name_clean = name.strip().lower()
    name_map = {
        "wordpress": "wordpress",
        "wp": "wordpress",
        "jquery": "jquery",
        "php": "php",
        "nginx": "nginx",
        "apache": "apache http server",
        "openssl": "openssl",
        "mysql": "mysql",
        "postgresql": "postgresql",
        "redis": "redis",
        "nodejs": "node.js",
        "node.js": "node.js",
    }
    search_name = name_map.get(name_clean, name_clean)

    if version:
        # Only include major.minor for better search results
        ver_parts = version.split(".")
        short_ver = ".".join(ver_parts[:2]) if len(ver_parts) >= 2 else version
        return f"{search_name} {short_ver}"
    return search_name


# ──────────────────────────────────────────────────────────
# CVE Matching
# ──────────────────────────────────────────────────────────

def match_cves_for_technologies(technologies, max_cves_per_tech=10):
    """Query NVD for CVEs matching each detected technology.

    Returns a list of matched CVE groups:
    [{technology: {...}, cves: [...], totalMatches: N}, ...]
    """
    matched_groups = []

    for tech in technologies:
        search_term = tech.get("searchTerm", "")
        if not search_term or len(search_term) < 3:
            continue

        cache_key = f"cvematch:{search_term}"
        cached = cache.get(cache_key)
        if cached:
            matched_groups.append(cached)
            continue

        _rate_limit()

        try:
            params = {
                "keywordSearch": search_term,
                "resultsPerPage": max_cves_per_tech,
            }

            logger.info(f"Querying NVD for '{search_term}'")
            resp = requests.get(
                NVD_BASE_URL, params=params,
                headers=_build_headers(), timeout=NVD_REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()

            cves = [_transform_cve(v) for v in data.get("vulnerabilities", [])]
            cves = enrich_cves_with_kev(cves)

            # Sort by score descending
            cves.sort(key=lambda c: c.get("score", 0), reverse=True)

            group = {
                "technology": tech,
                "cves": cves,
                "totalMatches": data.get("totalResults", 0),
                "searchTerm": search_term,
            }

            cache.set(cache_key, group, CVE_CACHE_TTL)
            matched_groups.append(group)

        except requests.exceptions.RequestException as e:
            logger.error(f"NVD match error for '{search_term}': {e}")
            matched_groups.append({
                "technology": tech,
                "cves": [],
                "totalMatches": 0,
                "error": str(e),
            })

    # Calculate summary stats
    all_cves = []
    for g in matched_groups:
        all_cves.extend(g.get("cves", []))

    # Deduplicate by CVE ID
    seen_ids = set()
    unique_cves = []
    for c in all_cves:
        if c["id"] not in seen_ids:
            seen_ids.add(c["id"])
            unique_cves.append(c)

    unique_cves.sort(key=lambda c: c.get("score", 0), reverse=True)

    summary = {
        "totalUniqueCVEs": len(unique_cves),
        "criticalCount": sum(1 for c in unique_cves if c.get("severity") == "CRITICAL"),
        "highCount": sum(1 for c in unique_cves if c.get("severity") == "HIGH"),
        "mediumCount": sum(1 for c in unique_cves if c.get("severity") == "MEDIUM"),
        "lowCount": sum(1 for c in unique_cves if c.get("severity") == "LOW"),
        "exploitedCount": sum(1 for c in unique_cves if c.get("isKnownExploited")),
        "techsScanned": len(technologies),
        "techsWithCVEs": sum(1 for g in matched_groups if g.get("cves")),
    }

    return {
        "groups": matched_groups,
        "allCVEs": unique_cves[:50],  # Top 50 by severity
        "summary": summary,
    }


# ──────────────────────────────────────────────────────────
# Combined: Scan + Match
# ──────────────────────────────────────────────────────────

def scan_and_match(domain):
    """Full pipeline: WhatWeb tech detect → NVD CVE match → KEV cross-ref."""
    logger.info(f"Starting scan-and-match pipeline for {domain}")
    start = time.time()

    # Step 1: Deep tech detection
    technologies = whatweb_scan(domain)

    # Step 2: Match CVEs for each technology
    matches = match_cves_for_technologies(technologies)
    matches["domain"] = domain
    matches["technologies"] = technologies
    matches["scanDuration"] = round(time.time() - start, 2)

    logger.info(
        f"Scan-and-match for {domain}: {len(technologies)} techs → "
        f"{matches['summary']['totalUniqueCVEs']} unique CVEs "
        f"({matches['summary']['criticalCount']} critical, "
        f"{matches['summary']['exploitedCount']} exploited) "
        f"in {matches['scanDuration']}s"
    )

    return matches
