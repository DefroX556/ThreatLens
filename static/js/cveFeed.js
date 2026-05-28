/* ══════════════════════════════════════════════════════════
   ThreatLens — CVE Feed Renderer
   ══════════════════════════════════════════════════════════ */

/** Render a single CVE card */
function renderCVECard(cve) {
  const sev = (cve.severity || 'N/A').toUpperCase();
  const sevClass = severityClass(sev);
  const score = cve.score ? cve.score.toFixed(1) : '—';

  return `
    <div class="tl-cve-card tl-cve-card--${sevClass} animate-in" data-cve-id="${escapeHtml(cve.id)}" onclick="openCVEDetail('${escapeHtml(cve.id)}')">
      <div class="tl-cve-card__header">
        <span class="tl-cve-card__id">${escapeHtml(cve.id)}</span>
        <div class="tl-cve-card__badges">
          ${cve.isKnownExploited ? '<span class="tl-badge tl-badge--kev">🔥 KEV</span>' : ''}
          <span class="tl-badge tl-badge--${sevClass}">${sev}</span>
          <span class="tl-badge tl-badge--score">${score}</span>
        </div>
      </div>
      <p class="tl-cve-card__desc">${escapeHtml(truncate(cve.description, 160))}</p>
      <div class="tl-cve-card__meta">
        <span class="tl-cve-card__meta-item">📅 ${formatDate(cve.published)}</span>
        ${cve.attackVector && cve.attackVector !== 'N/A' ? `<span class="tl-cve-card__meta-item">🎯 ${escapeHtml(cve.attackVector)}</span>` : ''}
        ${cve.weaknesses && cve.weaknesses.length ? `<span class="tl-cve-card__meta-item">🐛 ${escapeHtml(cve.weaknesses[0])}</span>` : ''}
      </div>
    </div>
  `;
}

/** Render the full CVE feed */
function renderFeed(cves, container) {
  if (!container) return;
  if (!cves || cves.length === 0) {
    container.innerHTML = `
      <div class="tl-empty">
        <div class="tl-empty__icon">🔍</div>
        <p>No CVEs found matching your criteria.</p>
      </div>
    `;
    return;
  }
  container.innerHTML = cves.map(renderCVECard).join('');
}

/** Append more CVEs to existing feed */
function appendToFeed(cves, container) {
  if (!container || !cves) return;
  container.insertAdjacentHTML('beforeend', cves.map(renderCVECard).join(''));
}

/** Render skeleton loading cards */
function renderFeedSkeleton(container, count = 6) {
  if (!container) return;
  container.innerHTML = Array(count)
    .fill('<div class="tl-skeleton tl-skeleton--card"></div>')
    .join('');
}
