"""CISA Known Exploited Vulnerabilities (KEV) catalog service."""

import time
import logging
import requests
from config import KEV_URL, KEV_REQUEST_TIMEOUT, KEV_CACHE_TTL
from services.cache_manager import cache

logger = logging.getLogger(__name__)


def _fetch_kev_catalog():
    """Fetch the full KEV catalog from CISA."""
    cache_key = "kev:catalog"
    cached = cache.get(cache_key)
    if cached:
        logger.info("KEV catalog served from cache")
        return cached

    try:
        logger.info("Fetching CISA KEV catalog...")
        response = requests.get(KEV_URL, timeout=KEV_REQUEST_TIMEOUT)
        response.raise_for_status()
        data = response.json()

        catalog = data.get("vulnerabilities", [])
        # Build a lookup map: CVE-ID → KEV entry
        kev_map = {}
        for entry in catalog:
            cve_id = entry.get("cveID", "")
            if cve_id:
                kev_map[cve_id] = {
                    "cveID": cve_id,
                    "vendorProject": entry.get("vendorProject", ""),
                    "product": entry.get("product", ""),
                    "vulnerabilityName": entry.get("vulnerabilityName", ""),
                    "dateAdded": entry.get("dateAdded", ""),
                    "shortDescription": entry.get("shortDescription", ""),
                    "requiredAction": entry.get("requiredAction", ""),
                    "dueDate": entry.get("dueDate", ""),
                    "knownRansomwareCampaignUse": entry.get("knownRansomwareCampaignUse", "Unknown"),
                    "notes": entry.get("notes", ""),
                }

        result = {
            "kevMap": kev_map,
            "totalCount": len(kev_map),
            "catalogVersion": data.get("catalogVersion", ""),
            "dateReleased": data.get("dateReleased", ""),
            "fetchedAt": time.time(),
        }

        cache.set(cache_key, result, KEV_CACHE_TTL)
        logger.info(f"KEV catalog loaded: {len(kev_map)} known exploited vulnerabilities")
        return result

    except requests.exceptions.RequestException as e:
        logger.error(f"KEV fetch error: {e}")
        return {"kevMap": {}, "totalCount": 0, "error": str(e)}


def get_kev_map():
    """Get the KEV lookup map (CVE-ID → KEV entry)."""
    catalog = _fetch_kev_catalog()
    return catalog.get("kevMap", {})


def is_known_exploited(cve_id):
    """Check if a CVE is in the KEV catalog."""
    kev_map = get_kev_map()
    return cve_id in kev_map


def get_kev_entry(cve_id):
    """Get KEV details for a specific CVE."""
    kev_map = get_kev_map()
    return kev_map.get(cve_id)


def get_kev_stats():
    """Get aggregate statistics from the KEV catalog."""
    catalog = _fetch_kev_catalog()
    kev_map = catalog.get("kevMap", {})

    if not kev_map:
        return {"totalCount": 0, "error": catalog.get("error")}

    # Count by vendor
    vendor_counts = {}
    ransomware_count = 0
    for entry in kev_map.values():
        vendor = entry.get("vendorProject", "Unknown")
        vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
        if entry.get("knownRansomwareCampaignUse", "").lower() == "known":
            ransomware_count += 1

    # Top 10 vendors
    top_vendors = sorted(vendor_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    return {
        "totalCount": len(kev_map),
        "ransomwareLinked": ransomware_count,
        "topVendors": [{"vendor": v, "count": c} for v, c in top_vendors],
        "catalogVersion": catalog.get("catalogVersion", ""),
    }


def enrich_cves_with_kev(cves):
    """Add KEV data to a list of CVE objects."""
    kev_map = get_kev_map()
    for cve in cves:
        cve_id = cve.get("id", "")
        kev_entry = kev_map.get(cve_id)
        if kev_entry:
            cve["isKnownExploited"] = True
            cve["kevData"] = kev_entry
        else:
            cve["isKnownExploited"] = False
            cve["kevData"] = None
    return cves
