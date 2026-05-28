/* ══════════════════════════════════════════════════════════
   ThreatLens — AI Analysis Panel (Ollama GLM 5.1)
   ══════════════════════════════════════════════════════════ */

/** Initialize AI panel */
async function initAI() {
  const analyzeBtn = document.getElementById('aiAnalyzeBtn');
  if (analyzeBtn) {
    analyzeBtn.addEventListener('click', runAIAnalysis);
  }

  // Check Ollama status
  try {
    const resp = await fetch('/api/ai/status');
    const status = await resp.json();
    const statusEl = document.getElementById('aiStatus');
    if (statusEl) {
      statusEl.className = `tl-ai-panel__status ${status.status}`;
      statusEl.innerHTML = `<span class="tl-ai-panel__status-dot"></span> ${status.status === 'online' ? 'GLM 5.1 Online' : 'Ollama Offline'}`;
    }
  } catch {
    const statusEl = document.getElementById('aiStatus');
    if (statusEl) {
      statusEl.className = 'tl-ai-panel__status offline';
      statusEl.innerHTML = '<span class="tl-ai-panel__status-dot"></span> Offline';
    }
  }
}

/** Run AI analysis on scan results */
async function runAIAnalysis() {
  if (!scanResults) {
    showToast('Run a domain scan first', 'error');
    return;
  }

  const analyzeBtn = document.getElementById('aiAnalyzeBtn');
  const body = document.getElementById('aiBody');

  analyzeBtn.disabled = true;
  body.innerHTML = '<div class="tl-loading"><div class="tl-spinner"></div><p>GLM 5.1 is analyzing scan results...</p></div>';

  try {
    const resp = await fetch('/api/ai/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(scanResults),
    });

    if (!resp.ok) throw new Error(`AI analysis failed: HTTP ${resp.status}`);

    // Stream the response
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let fullText = '';
    body.innerHTML = '';

    while (true) {
      const {done, value} = await reader.read();
      if (done) break;

      const chunk = decoder.decode(value, {stream: true});
      const lines = chunk.split('\n');

      for (const line of lines) {
        if (line.startsWith('data: ')) {
          const data = line.slice(6);
          if (data === '[DONE]') break;
          fullText += data;
          body.innerHTML = renderMarkdown(fullText) + '<span class="tl-ai-cursor"></span>';
          body.scrollTop = body.scrollHeight;
        }
      }
    }

    // Final render without cursor
    body.innerHTML = renderMarkdown(fullText);
    showToast('AI analysis complete', 'success');

  } catch (err) {
    body.innerHTML = `<div class="tl-error"><div class="tl-error__icon">⚠️</div><p>${escapeHtml(err.message)}</p></div>`;
    showToast('AI analysis failed', 'error');
  } finally {
    analyzeBtn.disabled = false;
  }
}

/** Simple markdown-to-HTML renderer */
function renderMarkdown(md) {
  let html = escapeHtml(md);

  // Headers
  html = html.replace(/^### (.+)$/gm, '<h3>$1</h3>');
  html = html.replace(/^## (.+)$/gm, '<h2>$1</h2>');
  html = html.replace(/^# (.+)$/gm, '<h1>$1</h1>');

  // Bold
  html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');

  // Italic
  html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');

  // Inline code
  html = html.replace(/`(.+?)`/g, '<code>$1</code>');

  // Bullet lists
  html = html.replace(/^- (.+)$/gm, '<li>$1</li>');
  html = html.replace(/(<li>.*<\/li>\n?)+/gs, '<ul>$&</ul>');

  // Numbered lists
  html = html.replace(/^\d+\. (.+)$/gm, '<li>$1</li>');

  // Line breaks
  html = html.replace(/\n\n/g, '</p><p>');
  html = html.replace(/\n/g, '<br>');

  // Emojis for severity (already present as text)
  html = '<p>' + html + '</p>';

  return html;
}
