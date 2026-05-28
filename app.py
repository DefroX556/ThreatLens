"""ThreatLens v2.0 — CVE Intelligence + Domain Scanner + AI Analysis.

Flask application with API proxy routes for NVD, CISA KEV,
domain reconnaissance scanning, and AI-powered analysis via Ollama.
"""

import logging
from flask import Flask, render_template, jsonify, request, Response, stream_with_context

from config import FLASK_HOST, FLASK_PORT, FLASK_DEBUG
from services import nvd_service, kev_service, data_processor
from services import scanner_service, ai_service, cve_matcher

# ── Logging ──────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ThreatLens")

# Suppress noisy urllib3 warnings for SSL verify=False
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Flask App ────────────────────────────────────────────────────────
app = Flask(__name__)


# ══════════════════════════════════════════════════════════════════════
# Page Routes
# ══════════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    """Serve the main dashboard page."""
    return render_template("index.html")


# ══════════════════════════════════════════════════════════════════════
# CVE API Routes (existing)
# ══════════════════════════════════════════════════════════════════════
@app.route("/api/cves")
def api_cves():
    """Fetch CVEs with optional keyword search and severity filter."""
    keyword = request.args.get("keyword", "").strip()
    severity = request.args.get("severity", "").upper().strip()
    limit = min(int(request.args.get("limit", 20)), 100)
    offset = int(request.args.get("offset", 0))

    if keyword:
        result = nvd_service.search_cves(
            keyword=keyword,
            severity=severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else None,
            results_per_page=limit, start_index=offset,
        )
    else:
        result = nvd_service.get_latest_cves(results_per_page=limit, start_index=offset)

    if result.get("cves"):
        result["cves"] = kev_service.enrich_cves_with_kev(result["cves"])
    return jsonify(result)


@app.route("/api/cves/<cve_id>")
def api_cve_detail(cve_id):
    """Fetch a specific CVE by ID."""
    cve = nvd_service.get_cve_by_id(cve_id)
    if cve is None:
        return jsonify({"error": "CVE not found"}), 404
    kev_entry = kev_service.get_kev_entry(cve_id)
    cve["isKnownExploited"] = kev_entry is not None
    cve["kevData"] = kev_entry
    return jsonify(cve)


@app.route("/api/stats")
def api_stats():
    """Get aggregated statistics for charts."""
    limit = min(int(request.args.get("limit", 50)), 200)
    result = nvd_service.get_latest_cves(results_per_page=limit, start_index=0)
    cves = kev_service.enrich_cves_with_kev(result.get("cves", []))
    stats = data_processor.generate_full_stats(cves)
    stats["totalInDatabase"] = result.get("totalResults", 0)
    return jsonify(stats)


@app.route("/api/kev")
def api_kev():
    """Get KEV catalog statistics."""
    return jsonify(kev_service.get_kev_stats())


# ══════════════════════════════════════════════════════════════════════
# Scanner API Routes (NEW)
# ══════════════════════════════════════════════════════════════════════
@app.route("/api/scan", methods=["POST"])
def api_full_scan():
    """Run a full domain reconnaissance scan."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    result = scanner_service.full_scan(domain)
    return jsonify(result)


@app.route("/api/scan/subdomains", methods=["POST"])
def api_scan_subdomains():
    """Enumerate subdomains for a domain."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    return jsonify(scanner_service.enumerate_subdomains(domain))


@app.route("/api/scan/ports", methods=["POST"])
def api_scan_ports():
    """Scan ports for a domain."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    return jsonify(scanner_service.scan_ports(domain))


@app.route("/api/scan/dns", methods=["POST"])
def api_scan_dns():
    """Lookup DNS records for a domain."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    return jsonify(scanner_service.lookup_dns(domain))


@app.route("/api/scan/headers", methods=["POST"])
def api_scan_headers():
    """Check HTTP security headers for a domain."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    return jsonify(scanner_service.check_headers(domain))


@app.route("/api/scan/ssl", methods=["POST"])
def api_scan_ssl():
    """Analyze SSL/TLS certificate for a domain."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    return jsonify(scanner_service.check_ssl(domain))


@app.route("/api/scan/match-cves", methods=["POST"])
def api_match_cves():
    """Scan domain with WhatWeb + match detected tech against NVD CVEs."""
    data = request.get_json()
    domain = data.get("domain", "").strip() if data else ""
    if not domain:
        return jsonify({"error": "Domain is required"}), 400
    result = cve_matcher.scan_and_match(domain)
    return jsonify(result)


# ══════════════════════════════════════════════════════════════════════
# AI Analysis Routes (NEW)
# ══════════════════════════════════════════════════════════════════════
@app.route("/api/ai/analyze", methods=["POST"])
def api_ai_analyze():
    """Stream AI analysis of scan results using Ollama GLM 5.1.

    Expects JSON body with scan results. Returns Server-Sent Events stream.
    """
    scan_data = request.get_json()
    if not scan_data:
        return jsonify({"error": "Scan data is required"}), 400

    def generate():
        for chunk in ai_service.analyze_scan_stream(scan_data):
            yield f"data: {chunk}\n\n"
        yield "data: [DONE]\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
    )


@app.route("/api/ai/status")
def api_ai_status():
    """Check Ollama AI status."""
    return jsonify(ai_service.check_ollama_status())


# ══════════════════════════════════════════════════════════════════════
# Health Check
# ══════════════════════════════════════════════════════════════════════
@app.route("/api/health")
def api_health():
    """Health check endpoint."""
    from services.cache_manager import cache
    ai_status = ai_service.check_ollama_status()
    return jsonify({
        "status": "operational",
        "service": "ThreatLens",
        "version": "2.0.0",
        "cache": cache.stats(),
        "ai": ai_status,
    })


# ── Main ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("  ThreatLens v2.0 — CVE Intel + Domain Scanner + AI")
    logger.info(f"  Running on http://{FLASK_HOST}:{FLASK_PORT}")
    logger.info("=" * 60)

    # Pre-warm KEV cache
    logger.info("Pre-warming KEV catalog cache...")
    kev_service.get_kev_stats()

    # Check Ollama
    ai_status = ai_service.check_ollama_status()
    logger.info(f"Ollama AI: {ai_status['status']} | Model: {ai_status['model']} | Available: {ai_status['modelAvailable']}")

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
