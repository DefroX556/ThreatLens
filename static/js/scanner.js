/* ══════════════════════════════════════════════════════════
   ThreatLens — Domain Scanner Frontend Logic v2
   Full pipeline: Recon → WhatWeb Tech Detect → NVD CVE Match → Live Dashboard
   ══════════════════════════════════════════════════════════ */

let scanResults = null;
let cveMatchResults = null;

const DANGEROUS_PORTS = new Set([21,22,23,25,53,110,135,139,143,445,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200,27017]);
const WARNING_PORTS = new Set([80,443,8000,8888,9090]);

/** Initialize scanner */
function initScanner() {
  const scanBtn = document.getElementById('scanBtn');
  const domainInput = document.getElementById('domainInput');

  if (scanBtn) {
    scanBtn.addEventListener('click', startFullPipeline);
  }
  if (domainInput) {
    domainInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') startFullPipeline();
    });
  }
}

/** Full pipeline: Recon → Tech Detect → CVE Match */
async function startFullPipeline() {
  const domainInput = document.getElementById('domainInput');
  const scanBtn = document.getElementById('scanBtn');
  const domain = domainInput?.value.trim();

  if (!domain) {
    showToast('Please enter a domain', 'error');
    return;
  }

  scanBtn.classList.add('loading');
  scanBtn.disabled = true;
  showProgress(true);
  clearResults();

  try {
    // ── STEP 1: Reconnaissance Scan ──
    updateStep('recon', 'running', 'Reconnaissance: subdomains, ports, DNS, headers, SSL...');
    setProgress(5);

    const reconResp = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain}),
    });
    if (!reconResp.ok) throw new Error(`Recon failed: HTTP ${reconResp.status}`);
    scanResults = await reconResp.json();
    updateStep('recon', 'done', `Recon done (${scanResults.scanDuration}s)`);
    setProgress(40);

    // Render recon results
    renderSubdomains(scanResults.subdomains);
    renderPorts(scanResults.ports);
    renderDNS(scanResults.dns);
    renderHeaders(scanResults.headers);
    renderSSL(scanResults.ssl);

    // ── STEP 2: WhatWeb Tech Detect + NVD CVE Matching ──
    updateStep('cve-match', 'running', 'WhatWeb scanning + NVD CVE matching...');
    setProgress(50);

    const matchResp = await fetch('/api/scan/match-cves', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain}),
    });
    if (!matchResp.ok) throw new Error(`CVE matching failed: HTTP ${matchResp.status}`);
    cveMatchResults = await matchResp.json();
    updateStep('cve-match', 'done', `${cveMatchResults.summary?.totalUniqueCVEs || 0} CVEs matched`);
    setProgress(90);

    // Render tech + matched CVEs
    renderDetectedTech(cveMatchResults.technologies || []);
    renderMatchedCVEsSummary(cveMatchResults.summary || {});
    renderMatchedCVEsList(cveMatchResults.allCVEs || []);
    renderTechCVEGroups(cveMatchResults.groups || []);

    setProgress(100);

    const critCount = cveMatchResults.summary?.criticalCount || 0;
    const totalCVEs = cveMatchResults.summary?.totalUniqueCVEs || 0;
    showToast(`Scan complete: ${totalCVEs} CVEs matched (${critCount} critical)`, critCount > 0 ? 'error' : 'success');

    // Enable AI analysis — merge scan + CVE results for AI
    const aiBtn = document.getElementById('aiAnalyzeBtn');
    if (aiBtn) aiBtn.disabled = false;

    // Merge CVE match data into scanResults for AI
    scanResults.cveMatches = cveMatchResults;

  } catch (err) {
    updateStep('pipeline', 'error', err.message);
    showToast(`Scan failed: ${err.message}`, 'error');
  } finally {
    scanBtn.classList.remove('loading');
    scanBtn.disabled = false;
  }
}

/** Show/hide progress bar */
function showProgress(show) {
  const el = document.getElementById('scanProgress');
  if (el) el.classList.toggle('active', show);
}

function setProgress(pct) {
  const fill = document.querySelector('.tl-scan-progress__fill');
  if (fill) fill.style.width = pct + '%';
}

function updateStep(step, status, text) {
  const stepsEl = document.getElementById('scanSteps');
  if (!stepsEl) return;
  const existing = stepsEl.querySelector(`[data-step="${step}"]`);
  const icon = status === 'running' ? '⏳' : status === 'done' ? '✅' : '❌';
  const html = `<span class="tl-scan-step ${status}" data-step="${step}">${icon} ${text}</span>`;
  if (existing) existing.outerHTML = html;
  else stepsEl.insertAdjacentHTML('beforeend', html);
}

function clearResults() {
  const container = document.getElementById('scanResultsGrid');
  if (container) container.innerHTML = '';
  const cveContainer = document.getElementById('matchedCVEsSection');
  if (cveContainer) cveContainer.innerHTML = '';
}

/** ──────────────────────────────────────────────────────
    RECON RESULT RENDERERS (existing)
    ────────────────────────────────────────────────────── */

function renderSubdomains(data) {
  if (!data || !data.subdomains) return;
  const container = document.getElementById('scanResultsGrid');
  const items = data.subdomains.slice(0, 50).map(s => `
    <div class="tl-sub-item">
      <span class="tl-sub-item__status ${s.alive ? 'alive' : 'dead'}"></span>
      <span class="tl-sub-item__name">${escapeHtml(s.subdomain)}</span>
      <span class="tl-sub-item__ip">${s.ip || '—'}</span>
    </div>
  `).join('');

  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">🌐 Subdomains</span>
        <span class="tl-result-card__count">${data.alive} alive / ${data.total} found</span>
      </div>
      <div class="tl-sub-list">${items || '<p class="text-muted text-sm">No subdomains found</p>'}</div>
    </div>
  `);
}

function renderPorts(data) {
  if (!data) return;
  const container = document.getElementById('scanResultsGrid');
  const rows = (data.ports || []).map(p => {
    const danger = DANGEROUS_PORTS.has(p.port) ? 'danger' : WARNING_PORTS.has(p.port) ? 'warning' : 'ok';
    return `<tr>
      <td><span class="tl-port-badge tl-port-badge--${danger}">${p.port}</span></td>
      <td>${p.protocol}</td>
      <td>${escapeHtml(p.service)}</td>
    </tr>`;
  }).join('');

  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">🔓 Open Ports</span>
        <span class="tl-result-card__count">${data.totalOpen} open</span>
      </div>
      ${rows ? `<table class="tl-port-table"><thead><tr><th>Port</th><th>Proto</th><th>Service</th></tr></thead><tbody>${rows}</tbody></table>` : '<p class="text-muted text-sm">No open ports found</p>'}
    </div>
  `);
}

function renderDNS(data) {
  if (!data || !data.records) return;
  const container = document.getElementById('scanResultsGrid');
  let rows = '';
  for (const [rtype, entries] of Object.entries(data.records)) {
    for (const entry of entries) {
      const val = typeof entry === 'object' ? JSON.stringify(entry) : entry;
      rows += `<tr><td><span class="tl-dns-type">${rtype}</span></td><td>${escapeHtml(val)}</td></tr>`;
    }
  }
  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">📋 DNS Records</span>
        <span class="tl-result-card__count">${data.totalTypes} types</span>
      </div>
      <table class="tl-dns-table"><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
    </div>
  `);
}

function renderHeaders(data) {
  if (!data || data.error) return;
  const container = document.getElementById('scanResultsGrid');
  const gradeClass = data.grade?.[0] || 'F';

  let headersList = '';
  (data.present || []).forEach(h => {
    headersList += `<div class="tl-header-item tl-header-item--present">✅ <span class="tl-header-item__name">${h.header}</span> <span class="tl-header-item__value">${escapeHtml(truncate(h.value,60))}</span></div>`;
  });
  (data.missing || []).forEach(h => {
    headersList += `<div class="tl-header-item tl-header-item--missing">❌ <span class="tl-header-item__name">${h.header}</span> <span class="tl-badge tl-badge--${h.severity === 'HIGH' ? 'critical' : h.severity === 'MEDIUM' ? 'medium' : 'low'}" style="font-size:0.55rem">${h.severity}</span></div>`;
  });

  let leakHtml = '';
  if (data.leaking && data.leaking.length) {
    leakHtml = '<div style="margin-top:var(--space-sm);padding-top:var(--space-sm);border-top:1px solid var(--glass-border)">' +
      data.leaking.map(h => `<div class="tl-header-item">⚠️ <span style="color:var(--severity-high)">${h.header}: ${escapeHtml(h.value)}</span></div>`).join('') + '</div>';
  }

  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">🛡️ Security Headers</span>
        <span class="tl-result-card__count">${data.score}%</span>
      </div>
      <div class="tl-header-score">
        <div class="tl-header-score__grade ${gradeClass}">${data.grade}</div>
        <div class="tl-header-score__pct">${data.present?.length || 0}/${data.totalChecked} headers present<br>Score: ${data.score}%</div>
      </div>
      ${headersList}${leakHtml}
    </div>
  `);
}

function renderSSL(data) {
  if (!data) return;
  const container = document.getElementById('scanResultsGrid');
  if (data.error) {
    container.insertAdjacentHTML('beforeend', `
      <div class="tl-result-card animate-in">
        <div class="tl-result-card__header"><span class="tl-result-card__title">🔒 SSL/TLS</span></div>
        <p style="color:var(--severity-critical);font-size:var(--font-size-sm)">❌ ${escapeHtml(data.error)}</p>
      </div>
    `);
    return;
  }
  const expiryColor = data.daysUntilExpiry > 30 ? 'var(--severity-low)' : data.daysUntilExpiry > 7 ? 'var(--severity-medium)' : 'var(--severity-critical)';
  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">🔒 SSL/TLS Certificate</span>
        <span class="tl-result-card__count" style="color:${data.valid ? 'var(--severity-low)' : 'var(--severity-critical)'}">${data.valid ? '✅ Valid' : '❌ Invalid'}</span>
      </div>
      <div class="tl-ssl-info">
        <div class="tl-ssl-row"><span class="tl-ssl-row__label">Subject</span><span class="tl-ssl-row__value">${escapeHtml(data.subject || '')}</span></div>
        <div class="tl-ssl-row"><span class="tl-ssl-row__label">Issuer</span><span class="tl-ssl-row__value">${escapeHtml(data.issuer || '')}</span></div>
        <div class="tl-ssl-row"><span class="tl-ssl-row__label">Protocol</span><span class="tl-ssl-row__value">${escapeHtml(data.protocol || '')}</span></div>
        <div class="tl-ssl-row"><span class="tl-ssl-row__label">Cipher</span><span class="tl-ssl-row__value">${escapeHtml(data.cipher || '')} (${data.cipherBits || 0} bits)</span></div>
        <div class="tl-ssl-row"><span class="tl-ssl-row__label">Expires</span><span class="tl-ssl-row__value" style="color:${expiryColor}">${escapeHtml(data.notAfter || '')} (${data.daysUntilExpiry} days)</span></div>
        ${data.sans && data.sans.length ? `<div class="tl-ssl-row"><span class="tl-ssl-row__label">SANs</span><span class="tl-ssl-row__value">${data.sans.slice(0,5).map(s => escapeHtml(s)).join(', ')}${data.sans.length > 5 ? ` +${data.sans.length-5} more` : ''}</span></div>` : ''}
      </div>
    </div>
  `);
}

/** ──────────────────────────────────────────────────────
    CVE MATCH RENDERERS (NEW)
    ────────────────────────────────────────────────────── */

/** Render WhatWeb detected technologies */
function renderDetectedTech(techs) {
  if (!techs || !techs.length) return;
  const container = document.getElementById('scanResultsGrid');

  const tags = techs.map(t => {
    const vLabel = t.version ? ` <strong>${escapeHtml(t.version)}</strong>` : '';
    return `<span class="tl-tech-tag">${escapeHtml(t.name)}${vLabel} <span class="tl-tech-tag__cat">${escapeHtml(t.category)}</span></span>`;
  }).join('');

  container.insertAdjacentHTML('beforeend', `
    <div class="tl-result-card tl-result-card--full animate-in">
      <div class="tl-result-card__header">
        <span class="tl-result-card__title">⚙️ Detected Technologies (WhatWeb)</span>
        <span class="tl-result-card__count">${techs.length} found</span>
      </div>
      <div class="tl-tech-tags">${tags}</div>
    </div>
  `);
}

/** Render matched CVEs summary stats */
function renderMatchedCVEsSummary(summary) {
  const section = document.getElementById('matchedCVEsSection');
  if (!section) return;

  const total = summary.totalUniqueCVEs || 0;
  if (total === 0) {
    section.innerHTML = `
      <div class="tl-cve-match-empty animate-in">
        <span style="font-size:2rem">✅</span>
        <p>No known CVEs matched for detected technologies</p>
      </div>
    `;
    return;
  }

  section.insertAdjacentHTML('beforeend', `
    <div class="tl-cve-match-summary animate-in">
      <div class="tl-cve-match-summary__header">
        <h3>⚡ Matched CVEs — Live Threat Dashboard</h3>
        <span class="text-sm mono text-muted">${summary.techsWithCVEs}/${summary.techsScanned} technologies had CVEs</span>
      </div>
      <div class="tl-cve-match-stats">
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--text-primary)">${total}</span>
          <span class="tl-match-stat__label">Total CVEs</span>
        </div>
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--severity-critical)">${summary.criticalCount || 0}</span>
          <span class="tl-match-stat__label">Critical</span>
        </div>
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--severity-high)">${summary.highCount || 0}</span>
          <span class="tl-match-stat__label">High</span>
        </div>
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--severity-medium)">${summary.mediumCount || 0}</span>
          <span class="tl-match-stat__label">Medium</span>
        </div>
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--severity-low)">${summary.lowCount || 0}</span>
          <span class="tl-match-stat__label">Low</span>
        </div>
        <div class="tl-match-stat">
          <span class="tl-match-stat__value" style="color:var(--accent-purple)">${summary.exploitedCount || 0}</span>
          <span class="tl-match-stat__label">🔥 Exploited</span>
        </div>
      </div>
    </div>
  `);
}

/** Render top matched CVEs list (sorted by severity) */
function renderMatchedCVEsList(cves) {
  if (!cves || !cves.length) return;
  const section = document.getElementById('matchedCVEsSection');
  if (!section) return;

  const cveCards = cves.slice(0, 30).map(cve => {
    const sevClass = (cve.severity || 'N/A').toLowerCase();
    const exploited = cve.isKnownExploited ? '<span class="tl-cve-exploited">🔥 EXPLOITED</span>' : '';
    const pubDate = cve.published ? new Date(cve.published).toLocaleDateString('en-US', {year:'numeric', month:'short', day:'numeric'}) : '';
    const desc = truncate(cve.description || '', 140);

    return `
      <div class="tl-matched-cve animate-in" onclick="openCVEModal('${cve.id}')">
        <div class="tl-matched-cve__header">
          <span class="tl-matched-cve__id">${cve.id}</span>
          <div class="tl-matched-cve__badges">
            ${exploited}
            <span class="tl-badge tl-badge--${sevClass}">${cve.severity}</span>
            ${cve.score ? `<span class="tl-matched-cve__score">${cve.score}</span>` : ''}
          </div>
        </div>
        <p class="tl-matched-cve__desc">${escapeHtml(desc)}</p>
        <div class="tl-matched-cve__footer">
          <span>📅 ${pubDate}</span>
          ${cve.attackVector ? `<span>🎯 ${cve.attackVector}</span>` : ''}
          ${cve.weaknesses && cve.weaknesses.length ? `<span>🔗 ${cve.weaknesses[0]}</span>` : ''}
        </div>
      </div>
    `;
  }).join('');

  section.insertAdjacentHTML('beforeend', `
    <div class="tl-matched-cves-grid">
      ${cveCards}
    </div>
  `);
}

/** Render per-technology CVE groups */
function renderTechCVEGroups(groups) {
  if (!groups || !groups.length) return;
  const section = document.getElementById('matchedCVEsSection');
  if (!section) return;

  // Only show groups that have CVEs
  const withCVEs = groups.filter(g => g.cves && g.cves.length > 0);
  if (!withCVEs.length) return;

  const groupCards = withCVEs.map(g => {
    const tech = g.technology || {};
    const topCVEs = g.cves.slice(0, 5).map(c => {
      const sev = (c.severity || 'N/A').toLowerCase();
      const exploited = c.isKnownExploited ? '🔥' : '';
      return `<div class="tl-group-cve" onclick="openCVEModal('${c.id}')">
        <span class="tl-group-cve__id">${c.id}</span>
        <span class="tl-badge tl-badge--${sev}" style="font-size:0.55rem">${c.severity}</span>
        <span class="tl-group-cve__score">${c.score || 'N/A'}</span>
        ${exploited}
      </div>`;
    }).join('');

    return `
      <div class="tl-result-card animate-in">
        <div class="tl-result-card__header">
          <span class="tl-result-card__title">📦 ${escapeHtml(tech.name)} ${tech.version ? escapeHtml(tech.version) : ''}</span>
          <span class="tl-result-card__count">${g.totalMatches} CVEs in NVD</span>
        </div>
        <div class="tl-group-cves">${topCVEs}</div>
        ${g.totalMatches > 5 ? `<p class="text-xs text-muted" style="margin-top:var(--space-sm)">Showing top 5 of ${g.totalMatches} total</p>` : ''}
      </div>
    `;
  }).join('');

  section.insertAdjacentHTML('beforeend', `
    <h3 style="color:var(--accent-cyan);font-family:var(--font-mono);font-size:var(--font-size-sm);text-transform:uppercase;letter-spacing:0.08em;margin:var(--space-xl) 0 var(--space-md)">📦 CVEs by Technology</h3>
    <div class="tl-tech-cve-groups">
      ${groupCards}
    </div>
  `);
}
