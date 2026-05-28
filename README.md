<div align="center">

# 🔍 ThreatLens

### Cybersecurity Reconnaissance & Threat Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![Ollama](https://img.shields.io/badge/AI-GLM_5.1-FF6F00?style=for-the-badge&logo=ai&logoColor=white)](https://ollama.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**Domain Reconnaissance → Technology Fingerprinting → CVE Matching → AI Security Analysis**

</div>

---

## ⚡ What is ThreatLens?

ThreatLens is a **production-grade cybersecurity intelligence platform** that automates the full attack surface assessment pipeline — from domain reconnaissance to AI-powered vulnerability analysis.

It combines multiple security tools into a single, beautiful dashboard that any security researcher or bug bounty hunter can use to quickly assess a target's security posture.

### Pipeline

```
Domain Input → Subdomain Enum → Port Scanning → DNS/Headers/SSL Analysis
                                                         ↓
                                              WhatWeb Tech Fingerprinting
                                                         ↓
                                              NVD CVE Matching (per tech)
                                                         ↓
                                              CISA KEV Cross-Reference
                                                         ↓
                                              GLM 5.1 AI Security Analysis
```

---

## 🎯 Features

### 📊 CVE Intelligence Dashboard
- Real-time CVE feed from **NVD/NIST API**
- CISA **Known Exploited Vulnerabilities** (KEV) cross-referencing
- Interactive severity charts (donut, timeline, vendors, attack vectors)
- CVE detail modal with full CVSS breakdown
- Keyword search & severity filtering

### 🔍 Domain Scanner
- **Subdomain Enumeration** — `subfinder` + `crt.sh` with alive check
- **Port Scanning** — `nmap` top 50 ports with service detection
- **DNS Records** — A, AAAA, MX, NS, TXT, CNAME, SOA via `dnspython`
- **Security Headers** — 9-header check with A-F grading system
- **SSL/TLS Analysis** — Certificate validation, cipher, expiry, SANs
- **Technology Detection** — `WhatWeb` deep fingerprinting with version extraction

### ⚡ Auto CVE Matching
- **WhatWeb** detects tech stack with version numbers
- Each technology is auto-queried against **NVD API**
- Results cross-referenced with **CISA KEV** for actively exploited CVEs
- Live dashboard with severity breakdown per technology
- Clickable CVE cards with CVSS scores and CWE references

### 🤖 AI Security Analysis
- **Ollama GLM 5.1** integration with Server-Sent Events streaming
- Context-aware analysis of full recon + CVE match results
- Actionable remediation priorities
- Real-time markdown rendering with blinking cursor

---

## 🚀 Quick Start

### Prerequisites

```bash
# Required tools
sudo apt install nmap whatweb
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Ollama (for AI analysis)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull glm-5.1:cloud
```

### Installation

```bash
git clone https://github.com/0xSteph/pentest-ai.git
cd pentest-ai

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run
python app.py
```

Open **http://localhost:5000** in your browser.

---

## 📁 Project Structure

```
pentest-ai/
├── app.py                          # Flask app — 14 API routes
├── config.py                       # Configuration constants
├── requirements.txt                # Python dependencies
├── services/
│   ├── __init__.py
│   ├── nvd_service.py              # NVD API 2.0 integration
│   ├── kev_service.py              # CISA KEV catalog
│   ├── scanner_service.py          # Domain recon (subfinder/nmap/dig/headers/SSL)
│   ├── cve_matcher.py              # WhatWeb + NVD CVE matching pipeline
│   ├── ai_service.py               # Ollama GLM 5.1 streaming
│   ├── cache_manager.py            # Thread-safe TTL cache
│   └── data_processor.py           # Chart data aggregation
├── templates/
│   └── index.html                  # Dashboard + Scanner + AI Panel
└── static/
    ├── css/
    │   ├── variables.css            # Design tokens
    │   ├── base.css                 # Reset & typography
    │   ├── layout.css               # Grid layout
    │   ├── components.css           # Cards, badges, modals
    │   ├── scanner.css              # Scanner & CVE match styles
    │   └── animations.css           # Micro-animations
    └── js/
        ├── app.js                   # Main bootstrap + tab navigation
        ├── charts.js                # Chart.js visualizations
        ├── cveFeed.js               # CVE feed rendering
        ├── detail.js                # CVE detail modal
        ├── search.js                # Debounced search
        ├── scanner.js               # Scanner + CVE match frontend
        ├── aiPanel.js               # AI streaming panel
        └── utils.js                 # Shared utilities
```

---

## 🛠️ API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/cves` | Fetch CVEs with keyword/severity filter |
| `GET` | `/api/cves/<id>` | Get CVE details by ID |
| `GET` | `/api/stats` | Aggregated statistics for charts |
| `GET` | `/api/kev` | CISA KEV catalog stats |
| `POST` | `/api/scan` | Full domain reconnaissance scan |
| `POST` | `/api/scan/subdomains` | Subdomain enumeration only |
| `POST` | `/api/scan/ports` | Port scan only |
| `POST` | `/api/scan/dns` | DNS records lookup |
| `POST` | `/api/scan/headers` | Security headers check |
| `POST` | `/api/scan/ssl` | SSL/TLS certificate analysis |
| `POST` | `/api/scan/match-cves` | WhatWeb + NVD CVE matching |
| `POST` | `/api/ai/analyze` | AI analysis (SSE stream) |
| `GET` | `/api/ai/status` | Ollama status check |
| `GET` | `/api/health` | Health check |

---

## 🔧 Configuration

Edit `config.py` to customize:

```python
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = ""              # Optional: NVD API key for higher rate limits
OLLAMA_MODEL = "glm-5.1:cloud"
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
```

---

## ⚠️ Disclaimer

This tool is designed for **authorized security testing only**. Only scan domains you have explicit permission to test. The developers are not responsible for any misuse of this tool.

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

**Built with 🔥 by [@0xSteph](https://github.com/0xSteph)**

*For bug bounty hunters, by a bug bounty hunter.*

</div>
