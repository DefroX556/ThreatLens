/* ══════════════════════════════════════════════════════════
   ThreatLens — Main Application Bootstrap
   ══════════════════════════════════════════════════════════ */

// Global state
window.allCVEs = [];
window.currentSearchQuery = '';
window.currentOffset = 0;
window.activeFilters = [];
window.filterKEV = false;
window.isLoading = false;
window.totalResults = 0;

/** Initialize the application */
async function init() {
  console.log('%c⚡ ThreatLens v2.0', 'color:#00f0ff;font-size:18px;font-weight:bold');
  console.log('%cCVE Intelligence + Domain Scanner + AI Analysis', 'color:#7c3aed;font-size:12px');

  // Bind events
  bindSearch();
  bindFilters();
  bindModalEvents();
  bindRefreshButton();
  bindLoadMore();
  bindTabs();

  // Initialize scanner & AI
  initScanner();
  initAI();

  // Initial data fetch
  await Promise.all([
    fetchAndRenderCVEs(),
    fetchAndRenderStats(),
  ]);
}

/** Bind tab navigation */
function bindTabs() {
  const tabs = document.querySelectorAll('.tl-tab');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      // Update tab active state
      tabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      // Update content visibility
      document.querySelectorAll('.tl-tab-content').forEach(c => c.classList.remove('active'));
      const content = document.getElementById(`tab-${target}`);
      if (content) content.classList.add('active');
    });
  });
}

/** Fetch CVEs and render the feed */
async function fetchAndRenderCVEs() {
  const grid = document.getElementById('feedGrid');
  const loadMoreBtn = document.getElementById('loadMoreBtn');

  if (window.isLoading) return;
  window.isLoading = true;

  // Show loading
  if (window.currentOffset === 0) {
    renderFeedSkeleton(grid);
  }
  if (loadMoreBtn) loadMoreBtn.disabled = true;

  try {
    let url = `/api/cves?limit=20&offset=${window.currentOffset}`;
    if (window.currentSearchQuery) {
      url += `&keyword=${encodeURIComponent(window.currentSearchQuery)}`;
    }

    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();

    if (data.error) {
      showError(grid, data.error);
      return;
    }

    window.totalResults = data.totalResults || 0;

    if (window.currentOffset === 0) {
      window.allCVEs = data.cves || [];
      renderFeed(window.allCVEs, grid);
    } else {
      window.allCVEs = [...window.allCVEs, ...(data.cves || [])];
      appendToFeed(data.cves || [], grid);
    }

    updateResultCount(window.allCVEs.length);

    // Show/hide load more
    if (loadMoreBtn) {
      const hasMore = window.allCVEs.length < window.totalResults;
      loadMoreBtn.style.display = hasMore ? 'inline-flex' : 'none';
      loadMoreBtn.disabled = false;
    }

    // Apply active filters
    if (window.activeFilters.length > 0 || window.filterKEV) {
      filterCurrentCVEs();
    }

  } catch (err) {
    console.error('Fetch CVEs error:', err);
    if (window.currentOffset === 0) {
      showError(grid, err.message);
    }
    showToast('Failed to fetch CVEs: ' + err.message, 'error');
  } finally {
    window.isLoading = false;
  }
}

/** Fetch stats and render charts + stat cards */
async function fetchAndRenderStats() {
  // Show skeleton
  const statsRow = document.getElementById('statsRow');
  if (statsRow) {
    statsRow.innerHTML = Array(4).fill('<div class="tl-skeleton tl-skeleton--stat animate-in"></div>').join('');
  }

  try {
    const resp = await fetch('/api/stats?limit=50');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const stats = await resp.json();

    // Render stat cards
    renderStatCards(stats);

    // Render charts
    renderSeverityDonut('chartSeverity', stats.severityDistribution || {});
    renderTimeline('chartTimeline', stats.timeline || []);
    renderVendorBar('chartVendors', stats.topVendors || []);
    renderAttackRadar('chartRadar', stats.attackVectors || {});

  } catch (err) {
    console.error('Fetch stats error:', err);
    showToast('Failed to load statistics', 'error');
  }
}

/** Render the 4 stat cards */
function renderStatCards(stats) {
  const statsRow = document.getElementById('statsRow');
  if (!statsRow) return;

  const cards = [
    {
      label: 'Total CVEs',
      value: stats.totalInDatabase || 0,
      icon: '🛡️',
      color: '#00f0ff',
      sub: `${stats.totalCVEs || 0} loaded`
    },
    {
      label: 'Critical',
      value: stats.criticalCount || 0,
      icon: '🔴',
      color: '#ff3e3e',
      sub: 'Critical severity'
    },
    {
      label: 'High Severity',
      value: stats.highCount || 0,
      icon: '🟠',
      color: '#ff8c00',
      sub: 'High severity'
    },
    {
      label: 'Known Exploited',
      value: stats.exploitedCount || 0,
      icon: '🔥',
      color: '#7c3aed',
      sub: 'In CISA KEV'
    },
  ];

  statsRow.innerHTML = cards.map((card, i) => `
    <div class="tl-stat-card animate-in" style="animation-delay:${i * 0.08}s">
      <div class="tl-stat-card__glow" style="background:${card.color}"></div>
      <div class="tl-stat-card__header">
        <span class="tl-stat-card__label">${card.label}</span>
        <span class="tl-stat-card__icon">${card.icon}</span>
      </div>
      <div class="tl-stat-card__value" style="color:${card.color}" data-target="${card.value}">0</div>
      <div class="tl-stat-card__sub">${card.sub}</div>
    </div>
  `).join('');

  // Animate counters
  setTimeout(() => {
    statsRow.querySelectorAll('.tl-stat-card__value').forEach(el => {
      const target = parseInt(el.dataset.target) || 0;
      animateCounter(el, target);
    });
  }, 200);
}

/** Show error state in a container */
function showError(container, message) {
  if (!container) return;
  container.innerHTML = `
    <div class="tl-error" style="grid-column:1/-1">
      <div class="tl-error__icon">⚠️</div>
      <p>${escapeHtml(message)}</p>
      <button class="tl-error__retry" onclick="window.currentOffset=0;fetchAndRenderCVEs()">Retry</button>
    </div>
  `;
}

/** Show toast notification */
function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `tl-toast tl-toast--${type}`;
  toast.innerHTML = `<span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.animation = 'slideOut 0.3s ease forwards';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

/** Bind modal close events */
function bindModalEvents() {
  const overlay = document.getElementById('cveModal');
  if (!overlay) return;

  // Close on overlay click
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) closeCVEModal();
  });

  // Close on Escape
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeCVEModal();
  });

  // Close button
  const closeBtn = overlay.querySelector('.tl-modal__close');
  if (closeBtn) closeBtn.addEventListener('click', closeCVEModal);
}

/** Bind refresh button */
function bindRefreshButton() {
  const btn = document.getElementById('refreshBtn');
  if (btn) {
    btn.addEventListener('click', async () => {
      btn.style.animation = 'spin 0.8s linear';
      window.currentOffset = 0;
      await Promise.all([fetchAndRenderCVEs(), fetchAndRenderStats()]);
      btn.style.animation = '';
      showToast('Dashboard refreshed', 'success');
    });
  }
}

/** Bind load more button */
function bindLoadMore() {
  const btn = document.getElementById('loadMoreBtn');
  if (btn) {
    btn.addEventListener('click', () => {
      window.currentOffset += 20;
      fetchAndRenderCVEs();
    });
  }
}

// ── Boot ──
document.addEventListener('DOMContentLoaded', init);
