/* ══════════════════════════════════════════════════════════
   ThreatLens — Search & Filter Logic
   ══════════════════════════════════════════════════════════ */

/** Bind search input events */
function bindSearch() {
  const input = document.getElementById('searchInput');
  const clearBtn = document.getElementById('searchClear');
  if (!input) return;

  const debouncedSearch = debounce((query) => {
    window.currentSearchQuery = query;
    window.currentOffset = 0;
    fetchAndRenderCVEs();
  }, 500);

  input.addEventListener('input', (e) => {
    const val = e.target.value.trim();
    if (clearBtn) clearBtn.classList.toggle('visible', val.length > 0);
    debouncedSearch(val);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      input.value = '';
      if (clearBtn) clearBtn.classList.remove('visible');
      window.currentSearchQuery = '';
      window.currentOffset = 0;
      fetchAndRenderCVEs();
    }
  });

  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      input.value = '';
      clearBtn.classList.remove('visible');
      window.currentSearchQuery = '';
      window.currentOffset = 0;
      input.focus();
      fetchAndRenderCVEs();
    });
  }
}

/** Bind severity filter buttons */
function bindFilters() {
  const filterBtns = document.querySelectorAll('.tl-filter-btn[data-severity]');
  filterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const severity = btn.dataset.severity;
      btn.classList.toggle('active');

      // Get active filters
      const activeFilters = Array.from(
        document.querySelectorAll('.tl-filter-btn[data-severity].active')
      ).map(b => b.dataset.severity);

      window.activeFilters = activeFilters;
      filterCurrentCVEs();
    });
  });

  // "Has Exploit" toggle
  const kevBtn = document.getElementById('filterKEV');
  if (kevBtn) {
    kevBtn.addEventListener('click', () => {
      kevBtn.classList.toggle('active');
      window.filterKEV = kevBtn.classList.contains('active');
      filterCurrentCVEs();
    });
  }
}

/** Filter currently loaded CVEs client-side */
function filterCurrentCVEs() {
  const grid = document.getElementById('feedGrid');
  if (!grid || !window.allCVEs) return;

  let filtered = [...window.allCVEs];

  // Severity filter
  if (window.activeFilters && window.activeFilters.length > 0) {
    filtered = filtered.filter(c =>
      window.activeFilters.includes((c.severity || '').toUpperCase())
    );
  }

  // KEV filter
  if (window.filterKEV) {
    filtered = filtered.filter(c => c.isKnownExploited);
  }

  renderFeed(filtered, grid);
  updateResultCount(filtered.length);
}

/** Update the result count display */
function updateResultCount(count) {
  const el = document.getElementById('resultCount');
  if (el) el.textContent = `${count} result${count !== 1 ? 's' : ''}`;
}
