"""Data processor for aggregating CVE statistics for charts."""

import logging
from collections import Counter, defaultdict
from datetime import datetime

logger = logging.getLogger(__name__)


def calculate_severity_distribution(cves):
    """Calculate severity breakdown from a list of CVEs."""
    dist = Counter()
    for cve in cves:
        severity = cve.get("severity", "N/A").upper()
        if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            dist[severity] += 1
        else:
            dist["UNSCORED"] += 1

    return {
        "CRITICAL": dist.get("CRITICAL", 0),
        "HIGH": dist.get("HIGH", 0),
        "MEDIUM": dist.get("MEDIUM", 0),
        "LOW": dist.get("LOW", 0),
        "UNSCORED": dist.get("UNSCORED", 0),
    }


def calculate_timeline(cves):
    """Group CVEs by published date for timeline chart."""
    date_counts = defaultdict(int)
    for cve in cves:
        published = cve.get("published", "")
        if published:
            try:
                dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
                date_key = dt.strftime("%Y-%m-%d")
                date_counts[date_key] += 1
            except (ValueError, TypeError):
                pass

    # Sort by date
    sorted_dates = sorted(date_counts.items())
    return [{"date": d, "count": c} for d, c in sorted_dates]


def calculate_top_vendors(cves, top_n=10):
    """Extract top affected vendors from CPE configurations."""
    vendor_counts = Counter()
    for cve in cves:
        configs = cve.get("configurations", [])
        seen_vendors = set()
        for config in configs:
            criteria = config.get("criteria", "")
            # CPE format: cpe:2.3:a:vendor:product:version:...
            parts = criteria.split(":")
            if len(parts) >= 5:
                vendor = parts[3]
                if vendor and vendor != "*" and vendor not in seen_vendors:
                    vendor_counts[vendor] += 1
                    seen_vendors.add(vendor)

        # Fallback: extract vendor from source identifier
        if not seen_vendors:
            source = cve.get("source", "")
            if "@" in source:
                domain = source.split("@")[1].split(".")[0]
                if domain:
                    vendor_counts[domain] += 1

    top = sorted(vendor_counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
    return [{"vendor": v.replace("_", " ").title(), "count": c} for v, c in top]


def calculate_attack_vectors(cves):
    """Calculate attack vector distribution for radar chart."""
    vectors = Counter()
    for cve in cves:
        av = cve.get("attackVector", "N/A")
        if av != "N/A":
            vectors[av] += 1

    return {
        "NETWORK": vectors.get("NETWORK", 0),
        "ADJACENT_NETWORK": vectors.get("ADJACENT_NETWORK", 0),
        "LOCAL": vectors.get("LOCAL", 0),
        "PHYSICAL": vectors.get("PHYSICAL", 0),
    }


def calculate_score_distribution(cves):
    """Group CVEs by CVSS score ranges."""
    ranges = {"0-2": 0, "2-4": 0, "4-6": 0, "6-8": 0, "8-10": 0}
    for cve in cves:
        score = cve.get("score", 0)
        if score <= 2:
            ranges["0-2"] += 1
        elif score <= 4:
            ranges["2-4"] += 1
        elif score <= 6:
            ranges["4-6"] += 1
        elif score <= 8:
            ranges["6-8"] += 1
        else:
            ranges["8-10"] += 1
    return ranges


def generate_full_stats(cves):
    """Generate all chart data from a CVE list."""
    exploited_count = sum(1 for c in cves if c.get("isKnownExploited", False))

    return {
        "totalCVEs": len(cves),
        "criticalCount": sum(1 for c in cves if c.get("severity") == "CRITICAL"),
        "highCount": sum(1 for c in cves if c.get("severity") == "HIGH"),
        "exploitedCount": exploited_count,
        "severityDistribution": calculate_severity_distribution(cves),
        "timeline": calculate_timeline(cves),
        "topVendors": calculate_top_vendors(cves),
        "attackVectors": calculate_attack_vectors(cves),
        "scoreDistribution": calculate_score_distribution(cves),
        "avgScore": round(
            sum(c.get("score", 0) for c in cves) / max(len(cves), 1), 1
        ),
    }
