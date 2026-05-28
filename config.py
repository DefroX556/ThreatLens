"""ThreatLens configuration constants."""

import os

# NVD API 2.0
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # Optional, increases rate limit
NVD_RESULTS_PER_PAGE = 20
NVD_REQUEST_TIMEOUT = 30  # seconds

# CISA KEV Feed
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_REQUEST_TIMEOUT = 30

# Cache TTLs (seconds)
CVE_CACHE_TTL = 300       # 5 minutes
KEV_CACHE_TTL = 3600      # 1 hour
STATS_CACHE_TTL = 300     # 5 minutes

# Rate limiting (NVD allows 5 req/30s without key, 50 with key)
NVD_RATE_LIMIT_DELAY = 6.5  # seconds between requests (no API key)
NVD_RATE_LIMIT_DELAY_WITH_KEY = 0.6

# Flask
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "true").lower() == "true"
