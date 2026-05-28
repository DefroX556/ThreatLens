/* ══════════════════════════════════════════════════════════
   ThreatLens — Utility Functions
   ══════════════════════════════════════════════════════════ */

/** Debounce a function call */
function debounce(fn, delay = 400) {
  let timer;
  return function (...args) {
    clearTimeout(timer);
    timer = setTimeout(() => fn.apply(this, args), delay);
  };
}

/** Format ISO date string to readable format */
function formatDate(isoString) {
  if (!isoString) return 'N/A';
  try {
    const d = new Date(isoString);
    return d.toLocaleDateString('en-US', {
      year: 'numeric', month: 'short', day: 'numeric'
    });
  } catch { return isoString; }
}

/** Format date for timeline */
function formatShortDate(isoString) {
  if (!isoString) return '';
  try {
    const d = new Date(isoString);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  } catch { return isoString; }
}

/** Get severity color CSS variable name */
function severityColor(severity) {
  const map = {
    'CRITICAL': 'var(--severity-critical)',
    'HIGH': 'var(--severity-high)',
    'MEDIUM': 'var(--severity-medium)',
    'LOW': 'var(--severity-low)',
  };
  return map[severity] || 'var(--severity-unscored)';
}

/** Get severity raw hex color */
function severityHex(severity) {
  const map = {
    'CRITICAL': '#ff3e3e',
    'HIGH': '#ff8c00',
    'MEDIUM': '#ffd700',
    'LOW': '#00cc66',
  };
  return map[severity] || '#6b7280';
}

/** Get severity CSS class suffix */
function severityClass(severity) {
  return (severity || '').toLowerCase();
}

/** Animate a number counting up */
function animateCounter(element, target, duration = 1200) {
  const start = 0;
  const startTime = performance.now();

  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
    const current = Math.floor(start + (target - start) * eased);
    element.textContent = current.toLocaleString();
    if (progress < 1) requestAnimationFrame(update);
  }
  requestAnimationFrame(update);
}

/** Truncate text */
function truncate(str, maxLen = 150) {
  if (!str || str.length <= maxLen) return str || '';
  return str.slice(0, maxLen) + '…';
}

/** Escape HTML */
function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

/** Time ago from ISO string */
function timeAgo(isoString) {
  if (!isoString) return '';
  const now = new Date();
  const then = new Date(isoString);
  const diffMs = now - then;
  const diffMins = Math.floor(diffMs / 60000);
  const diffHrs = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  if (diffMins < 1) return 'just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHrs < 24) return `${diffHrs}h ago`;
  if (diffDays < 30) return `${diffDays}d ago`;
  return formatDate(isoString);
}
