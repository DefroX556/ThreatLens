"""NVD (National Vulnerability Database) API 2.0 service."""

import time
import logging
from datetime import datetime, timedelta, timezone
import requests
from config import (
    NVD_BASE_URL, NVD_API_KEY, NVD_RESULTS_PER_PAGE,
    NVD_REQUEST_TIMEOUT, NVD_RATE_LIMIT_DELAY,
    NVD_RATE_LIMIT_DELAY_WITH_KEY, CVE_CACHE_TTL
)
from services.cache_manager import cache

logger = logging.getLogger(__name__)

# Track last request time for rate limiting
_last_request_time = 0


def _rate_limit():
    """Enforce NVD rate limiting."""
    global _last_request_time
    delay = NVD_RATE_LIMIT_DELAY_WITH_KEY if NVD_API_KEY else NVD_RATE_LIMIT_DELAY
    elapsed = time.time() - _last_request_time
    if elapsed < delay:
        time.sleep(delay - elapsed)
    _last_request_time = time.time()


def _build_headers():
    """Build request headers, including API key if available."""
    headers = {"Accept": "application/json", "User-Agent": "ThreatLens/1.0"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    return headers


def _transform_cve(vuln_item):
    """Transform raw NVD CVE item into a clean structure."""
    cve = vuln_item.get("cve", {})
    cve_id = cve.get("id", "N/A")

    # Extract descriptions (English preferred)
    descriptions = cve.get("descriptions", [])
    description = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        descriptions[0]["value"] if descriptions else "No description available"
    )

    # Extract CVSS v3.1 metrics
    metrics = cve.get("metrics", {})
    cvss_v31 = metrics.get("cvssMetricV31", [])
    cvss_v30 = metrics.get("cvssMetricV30", [])
    cvss_v2 = metrics.get("cvssMetricV2", [])

    cvss_data = {}
    severity = "N/A"
    score = 0.0
    vector_string = ""

    if cvss_v31:
        cvss_data = cvss_v31[0].get("cvssData", {})
        severity = cvss_data.get("baseSeverity", "N/A")
        score = cvss_data.get("baseScore", 0.0)
        vector_string = cvss_data.get("vectorString", "")
    elif cvss_v30:
        cvss_data = cvss_v30[0].get("cvssData", {})
        severity = cvss_data.get("baseSeverity", "N/A")
        score = cvss_data.get("baseScore", 0.0)
        vector_string = cvss_data.get("vectorString", "")
    elif cvss_v2:
        cvss_data = cvss_v2[0].get("cvssData", {})
        severity = cvss_v2[0].get("baseSeverity", "N/A")
        score = cvss_data.get("baseScore", 0.0)
        vector_string = cvss_data.get("vectorString", "")

    # Extract references
    references = [
        {"url": ref.get("url", ""), "source": ref.get("source", ""), "tags": ref.get("tags", [])}
        for ref in cve.get("references", [])
    ]

    # Extract weaknesses (CWE)
    weaknesses = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en":
                weaknesses.append(desc.get("value", ""))

    # Extract CPE configurations
    configurations = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable", False):
                    configurations.append({
                        "criteria": match.get("criteria", ""),
                        "versionStart": match.get("versionStartIncluding", ""),
                        "versionEnd": match.get("versionEndIncluding",
                                                 match.get("versionEndExcluding", "")),
                    })

    # Parse vector string for attack metrics
    attack_vector = cvss_data.get("attackVector", _parse_vector(vector_string, "AV"))
    attack_complexity = cvss_data.get("attackComplexity", _parse_vector(vector_string, "AC"))
    privileges_required = cvss_data.get("privilegesRequired", _parse_vector(vector_string, "PR"))
    user_interaction = cvss_data.get("userInteraction", _parse_vector(vector_string, "UI"))

    return {
        "id": cve_id,
        "description": description,
        "severity": severity.upper() if severity else "N/A",
        "score": score,
        "vectorString": vector_string,
        "attackVector": attack_vector,
        "attackComplexity": attack_complexity,
        "privilegesRequired": privileges_required,
        "userInteraction": user_interaction,
        "published": cve.get("published", ""),
        "lastModified": cve.get("lastModified", ""),
        "references": references[:10],  # Limit to 10
        "weaknesses": weaknesses,
        "configurations": configurations[:10],
        "source": cve.get("sourceIdentifier", ""),
        "status": cve.get("vulnStatus", ""),
    }


def _parse_vector(vector_string, metric):
    """Parse a CVSS vector string to extract a specific metric value."""
    if not vector_string:
        return "N/A"
    parts = vector_string.split("/")
    for part in parts:
        if part.startswith(f"{metric}:"):
            val = part.split(":")[1]
            mapping = {
                "AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
                "AC": {"L": "LOW", "H": "HIGH"},
                "PR": {"N": "NONE", "L": "LOW", "H": "HIGH"},
                "UI": {"N": "NONE", "R": "REQUIRED"},
            }
            return mapping.get(metric, {}).get(val, val)
    return "N/A"


def get_latest_cves(results_per_page=NVD_RESULTS_PER_PAGE, start_index=0):
    """Fetch the latest CVEs from NVD."""
    cache_key = f"cves:latest:{results_per_page}:{start_index}"
    cached_result = cache.get(cache_key)
    if cached_result:
        logger.info(f"Cache hit for {cache_key}")
        return cached_result

    _rate_limit()

    params = {
        "resultsPerPage": results_per_page,
        "startIndex": start_index,
        "pubStartDate": (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%dT00:00:00.000"),
        "pubEndDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT23:59:59.999"),
    }

    try:
        logger.info(f"Fetching latest CVEs from NVD (index={start_index}, count={results_per_page})")
        response = requests.get(
            NVD_BASE_URL, params=params, headers=_build_headers(), timeout=NVD_REQUEST_TIMEOUT
        )
        response.raise_for_status()
        data = response.json()

        result = {
            "cves": [_transform_cve(v) for v in data.get("vulnerabilities", [])],
            "totalResults": data.get("totalResults", 0),
            "resultsPerPage": data.get("resultsPerPage", results_per_page),
            "startIndex": data.get("startIndex", start_index),
            "timestamp": time.time(),
        }

        cache.set(cache_key, result, CVE_CACHE_TTL)
        logger.info(f"Fetched {len(result['cves'])} CVEs (total: {result['totalResults']})")
        return result

    except requests.exceptions.RequestException as e:
        logger.error(f"NVD API error: {e}")
        return {"cves": [], "totalResults": 0, "error": str(e)}


def search_cves(keyword, severity=None, results_per_page=NVD_RESULTS_PER_PAGE, start_index=0):
    """Search CVEs by keyword and optional severity filter."""
    cache_key = f"cves:search:{keyword}:{severity}:{results_per_page}:{start_index}"
    cached_result = cache.get(cache_key)
    if cached_result:
        return cached_result

    _rate_limit()

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": results_per_page,
        "startIndex": start_index,
    }
    if severity and severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        params["cvssV3Severity"] = severity

    try:
        logger.info(f"Searching NVD for '{keyword}' (severity={severity})")
        response = requests.get(
            NVD_BASE_URL, params=params, headers=_build_headers(), timeout=NVD_REQUEST_TIMEOUT
        )
        response.raise_for_status()
        data = response.json()

        result = {
            "cves": [_transform_cve(v) for v in data.get("vulnerabilities", [])],
            "totalResults": data.get("totalResults", 0),
            "resultsPerPage": data.get("resultsPerPage", results_per_page),
            "startIndex": data.get("startIndex", start_index),
            "keyword": keyword,
            "timestamp": time.time(),
        }

        cache.set(cache_key, result, CVE_CACHE_TTL)
        return result

    except requests.exceptions.RequestException as e:
        logger.error(f"NVD search error: {e}")
        return {"cves": [], "totalResults": 0, "error": str(e)}


def get_cve_by_id(cve_id):
    """Fetch a specific CVE by ID."""
    cache_key = f"cve:{cve_id}"
    cached_result = cache.get(cache_key)
    if cached_result:
        return cached_result

    _rate_limit()

    params = {"cveId": cve_id}

    try:
        logger.info(f"Fetching CVE {cve_id}")
        response = requests.get(
            NVD_BASE_URL, params=params, headers=_build_headers(), timeout=NVD_REQUEST_TIMEOUT
        )
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulnerabilities", [])
        if vulns:
            result = _transform_cve(vulns[0])
            cache.set(cache_key, result, CVE_CACHE_TTL)
            return result
        return None

    except requests.exceptions.RequestException as e:
        logger.error(f"NVD CVE lookup error: {e}")
        return None
