"""AI analysis service using Ollama GLM 5.1.

Streams security analysis of scan results through the local Ollama API.
"""

import json
import logging
import requests

logger = logging.getLogger(__name__)

OLLAMA_BASE = "http://localhost:11434"
OLLAMA_MODEL = "glm-5.1:cloud"

SYSTEM_PROMPT = """You are ThreatLens AI — an expert cybersecurity analyst specializing in attack surface assessment and vulnerability analysis. You analyze reconnaissance scan results and provide actionable intelligence.

Your analysis should include:
1. **Executive Summary** — 2-3 sentence overview of the target's security posture
2. **Critical Findings** — High-risk issues that need immediate attention (use 🔴 for critical, 🟠 for high, 🟡 for medium)
3. **Attack Surface Analysis** — What's exposed, potential attack vectors
4. **Subdomain Intelligence** — Notable subdomains, patterns, potential dev/staging environments
5. **Port & Service Risks** — Dangerous open ports, outdated services
6. **Header & SSL Assessment** — Missing security headers, SSL weaknesses
7. **Technology Risks** — Known vulnerabilities in detected technologies
8. **Remediation Priorities** — Top 5 actionable fixes ranked by impact

Format your response in clean markdown with headers and bullet points. Be specific and technical — this is for a security researcher, not a manager. Reference specific CVEs where relevant."""


def _build_scan_summary(scan_data):
    """Convert scan results into a text summary for the AI."""
    parts = []
    domain = scan_data.get("domain", "unknown")
    parts.append(f"# Reconnaissance Scan Results for: {domain}\n")

    # Subdomains
    subs = scan_data.get("subdomains", {})
    if subs.get("subdomains"):
        parts.append(f"## Subdomains ({subs.get('total', 0)} found, {subs.get('alive', 0)} alive)")
        for s in subs["subdomains"][:30]:
            status = "✅ ALIVE" if s["alive"] else "❌ DEAD"
            parts.append(f"- {s['subdomain']} → {s.get('ip', 'N/A')} [{status}]")
        if subs.get("total", 0) > 30:
            parts.append(f"- ... and {subs['total'] - 30} more")
        parts.append("")

    # Ports
    ports = scan_data.get("ports", {})
    if ports.get("ports"):
        parts.append(f"## Open Ports ({ports.get('totalOpen', 0)} open)")
        for p in ports["ports"]:
            parts.append(f"- Port {p['port']}/{p['protocol']} — {p['service']}")
        parts.append("")

    # DNS
    dns = scan_data.get("dns", {})
    if dns.get("records"):
        parts.append("## DNS Records")
        for rtype, entries in dns["records"].items():
            for e in entries:
                if isinstance(e, dict):
                    parts.append(f"- {rtype}: {json.dumps(e)}")
                else:
                    parts.append(f"- {rtype}: {e}")
        parts.append("")

    # Headers
    hdrs = scan_data.get("headers", {})
    if not hdrs.get("error"):
        parts.append(f"## HTTP Security Headers (Score: {hdrs.get('score', 0)}% — Grade: {hdrs.get('grade', 'F')})")
        if hdrs.get("present"):
            parts.append("### Present:")
            for h in hdrs["present"]:
                parts.append(f"- ✅ {h['header']}: {h['value'][:80]}")
        if hdrs.get("missing"):
            parts.append("### Missing:")
            for h in hdrs["missing"]:
                parts.append(f"- ❌ {h['header']} [{h['severity']}] — {h['description']}")
        if hdrs.get("leaking"):
            parts.append("### Information Leakage:")
            for h in hdrs["leaking"]:
                parts.append(f"- ⚠️ {h['header']}: {h['value']}")
        parts.append("")

    # SSL
    ssl_data = scan_data.get("ssl", {})
    if not ssl_data.get("error"):
        parts.append("## SSL/TLS Certificate")
        parts.append(f"- Valid: {ssl_data.get('valid', False)}")
        parts.append(f"- Subject: {ssl_data.get('subject', 'N/A')}")
        parts.append(f"- Issuer: {ssl_data.get('issuer', 'N/A')}")
        parts.append(f"- Protocol: {ssl_data.get('protocol', 'N/A')}")
        parts.append(f"- Cipher: {ssl_data.get('cipher', 'N/A')} ({ssl_data.get('cipherBits', 0)} bits)")
        parts.append(f"- Expires: {ssl_data.get('notAfter', 'N/A')} ({ssl_data.get('daysUntilExpiry', 'N/A')} days)")
        if ssl_data.get("sans"):
            parts.append(f"- SANs: {', '.join(ssl_data['sans'][:10])}")
        parts.append("")
    elif ssl_data.get("error"):
        parts.append(f"## SSL/TLS: ❌ ERROR — {ssl_data['error']}\n")

    # Technologies
    tech = scan_data.get("technologies", {})
    if tech.get("technologies"):
        parts.append(f"## Detected Technologies ({tech.get('totalDetected', 0)})")
        for t in tech["technologies"]:
            parts.append(f"- {t['name']} [{t['category']}] (via {t['source']})")
        parts.append("")

    # CVE Matches (from WhatWeb + NVD pipeline)
    cve_matches = scan_data.get("cveMatches", {})
    if cve_matches:
        summary_data = cve_matches.get("summary", {})
        parts.append(f"## MATCHED CVEs FROM NVD (Auto-detected via tech fingerprinting)")
        parts.append(f"- Total unique CVEs: {summary_data.get('totalUniqueCVEs', 0)}")
        parts.append(f"- Critical: {summary_data.get('criticalCount', 0)}")
        parts.append(f"- High: {summary_data.get('highCount', 0)}")
        parts.append(f"- Medium: {summary_data.get('mediumCount', 0)}")
        parts.append(f"- Actively Exploited (CISA KEV): {summary_data.get('exploitedCount', 0)}")
        parts.append("")

        all_cves = cve_matches.get("allCVEs", [])
        if all_cves:
            parts.append("### Top Matched CVEs (by severity):")
            for c in all_cves[:20]:
                exploited = " [🔥 ACTIVELY EXPLOITED]" if c.get("isKnownExploited") else ""
                parts.append(f"- **{c['id']}** [{c.get('severity','N/A')}] Score:{c.get('score',0)} — {c.get('description','')[:120]}{exploited}")
            parts.append("")

        groups = cve_matches.get("groups", [])
        if groups:
            parts.append("### CVEs by Technology:")
            for g in groups:
                tech_info = g.get("technology", {})
                if g.get("cves"):
                    parts.append(f"- **{tech_info.get('name','')} {tech_info.get('version','')}**: {g.get('totalMatches',0)} CVEs in NVD")
            parts.append("")

    return "\n".join(parts)


def analyze_scan_stream(scan_data):
    """Stream AI analysis of scan results. Yields chunks of text."""
    summary = _build_scan_summary(scan_data)

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Analyze this reconnaissance scan and provide a comprehensive security assessment:\n\n{summary}"}
        ],
        "stream": True,
        "options": {
            "temperature": 0.3,
            "num_predict": 4096,
        }
    }

    try:
        logger.info(f"Starting AI analysis with {OLLAMA_MODEL}")
        resp = requests.post(
            f"{OLLAMA_BASE}/api/chat",
            json=payload,
            stream=True,
            timeout=120,
        )
        resp.raise_for_status()

        for line in resp.iter_lines():
            if line:
                try:
                    data = json.loads(line)
                    msg = data.get("message", {})
                    content = msg.get("content", "")
                    if content:
                        yield content
                    if data.get("done", False):
                        break
                except json.JSONDecodeError:
                    continue

    except requests.exceptions.ConnectionError:
        yield "\n\n❌ **Error:** Cannot connect to Ollama. Is it running on localhost:11434?\n"
    except Exception as e:
        yield f"\n\n❌ **Error:** AI analysis failed: {str(e)}\n"
        logger.error(f"AI analysis error: {e}")


def check_ollama_status():
    """Check if Ollama is running and the model is available."""
    try:
        resp = requests.get(f"{OLLAMA_BASE}/api/tags", timeout=5)
        if resp.status_code == 200:
            models = resp.json().get("models", [])
            model_names = [m.get("name", "") for m in models]
            return {
                "status": "online",
                "model": OLLAMA_MODEL,
                "modelAvailable": OLLAMA_MODEL in model_names,
                "availableModels": model_names,
            }
    except:
        pass
    return {"status": "offline", "model": OLLAMA_MODEL, "modelAvailable": False}
