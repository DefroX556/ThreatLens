/* ══════════════════════════════════════════════════════════
   ThreatLens — CVE Detail Modal
   ══════════════════════════════════════════════════════════ */

/** Open the CVE detail modal */
async function openCVEDetail(cveId) {
  const overlay = document.getElementById('cveModal');
  if (!overlay) return;

  // Show modal with loading
  overlay.classList.add('open');
  document.body.style.overflow = 'hidden';

  const body = overlay.querySelector('.tl-modal__body');
  const title = overlay.querySelector('.tl-modal__title');
  title.textContent = cveId;
  body.innerHTML = '<div class="tl-loading"><div class="tl-spinner"></div><p>Loading CVE details...</p></div>';

  try {
    const resp = await fetch(`/api/cves/${cveId}`);
    if (!resp.ok) throw new Error('Failed to fetch CVE');
    const cve = await resp.json();
    renderModalContent(cve, body, title);
  } catch (err) {
    body.innerHTML = `<div class="tl-error"><div class="tl-error__icon">⚠️</div><p>Failed to load details: ${escapeHtml(err.message)}</p></div>`;
  }
}

/** Render modal content */
function renderModalContent(cve, body, titleEl) {
  const sev = (cve.severity || 'N/A').toUpperCase();
  const sevClass = severityClass(sev);

  titleEl.innerHTML = `${escapeHtml(cve.id)} <span class="tl-badge tl-badge--${sevClass}" style="margin-left:8px;font-size:0.7rem">${sev}</span>`;

  let html = '';

  // Score & Severity
  html += `
    <div>
      <div class="tl-modal__section-title">📊 CVSS Score</div>
      <div style="display:flex;align-items:center;gap:var(--space-md);flex-wrap:wrap">
        <div style="font-size:2.5rem;font-weight:800;font-family:var(--font-mono);color:${severityHex(sev)}">${cve.score ? cve.score.toFixed(1) : '—'}</div>
        <div style="font-size:var(--font-size-xs);color:var(--text-muted);font-family:var(--font-mono);word-break:break-all">${escapeHtml(cve.vectorString || 'N/A')}</div>
      </div>
    </div>
  `;

  // CVSS Breakdown
  if (cve.vectorString) {
    html += `
      <div>
        <div class="tl-modal__section-title">🔬 CVSS Vector Breakdown</div>
        <div class="tl-cvss-bar">
          <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Attack Vector</span><span class="tl-cvss-bar__value">${escapeHtml(cve.attackVector || 'N/A')}</span></div>
          <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Complexity</span><span class="tl-cvss-bar__value">${escapeHtml(cve.attackComplexity || 'N/A')}</span></div>
          <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Privileges</span><span class="tl-cvss-bar__value">${escapeHtml(cve.privilegesRequired || 'N/A')}</span></div>
          <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">User Interaction</span><span class="tl-cvss-bar__value">${escapeHtml(cve.userInteraction || 'N/A')}</span></div>
        </div>
      </div>
    `;
  }

  // KEV Alert
  if (cve.isKnownExploited && cve.kevData) {
    const k = cve.kevData;
    html += `
      <div class="tl-kev-alert">
        <div class="tl-kev-alert__title">🔥 Known Exploited Vulnerability (CISA KEV)</div>
        <div class="tl-kev-alert__text">
          <strong>Vendor:</strong> ${escapeHtml(k.vendorProject || '')} — ${escapeHtml(k.product || '')}<br>
          <strong>Required Action:</strong> ${escapeHtml(k.requiredAction || 'N/A')}<br>
          <strong>Due Date:</strong> ${escapeHtml(k.dueDate || 'N/A')}<br>
          <strong>Ransomware Use:</strong> ${escapeHtml(k.knownRansomwareCampaignUse || 'Unknown')}
        </div>
      </div>
    `;
  }

  // Description
  html += `
    <div>
      <div class="tl-modal__section-title">📝 Description</div>
      <p class="tl-modal__desc">${escapeHtml(cve.description || 'No description available.')}</p>
    </div>
  `;

  // Weaknesses
  if (cve.weaknesses && cve.weaknesses.length) {
    html += `
      <div>
        <div class="tl-modal__section-title">🐛 Weaknesses (CWE)</div>
        <div style="display:flex;gap:var(--space-xs);flex-wrap:wrap">
          ${cve.weaknesses.map(w => `<span class="tl-badge tl-badge--score">${escapeHtml(w)}</span>`).join('')}
        </div>
      </div>
    `;
  }

  // Dates
  html += `
    <div>
      <div class="tl-modal__section-title">📅 Dates</div>
      <div class="tl-cvss-bar">
        <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Published</span><span class="tl-cvss-bar__value">${formatDate(cve.published)}</span></div>
        <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Last Modified</span><span class="tl-cvss-bar__value">${formatDate(cve.lastModified)}</span></div>
        <div class="tl-cvss-bar__row"><span class="tl-cvss-bar__label">Status</span><span class="tl-cvss-bar__value">${escapeHtml(cve.status || 'N/A')}</span></div>
      </div>
    </div>
  `;

  // References
  if (cve.references && cve.references.length) {
    html += `
      <div>
        <div class="tl-modal__section-title">🔗 References</div>
        <ul class="tl-ref-list">
          ${cve.references.map(r => `
            <li>
              <a href="${escapeHtml(r.url)}" target="_blank" rel="noopener">${escapeHtml(truncate(r.url, 80))}</a>
              ${r.tags ? r.tags.map(t => `<span class="tl-ref-tag">${escapeHtml(t)}</span>`).join('') : ''}
            </li>
          `).join('')}
        </ul>
      </div>
    `;
  }

  body.innerHTML = html;
}

/** Close the modal */
function closeCVEModal() {
  const overlay = document.getElementById('cveModal');
  if (overlay) {
    overlay.classList.remove('open');
    document.body.style.overflow = '';
  }
}
