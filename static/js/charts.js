/* ══════════════════════════════════════════════════════════
   ThreatLens — Chart Renderers (Chart.js)
   ══════════════════════════════════════════════════════════ */

// Chart instances for cleanup
let chartInstances = {};

/** Destroy a chart instance by key */
function destroyChart(key) {
  if (chartInstances[key]) {
    chartInstances[key].destroy();
    delete chartInstances[key];
  }
}

/** Common chart defaults */
function getChartDefaults() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        labels: {
          color: '#94a3b8',
          font: { family: "'JetBrains Mono', monospace", size: 11 },
          padding: 12,
          usePointStyle: true,
          pointStyleWidth: 8,
        }
      },
      tooltip: {
        backgroundColor: '#1f2937',
        titleColor: '#f1f5f9',
        bodyColor: '#94a3b8',
        borderColor: 'rgba(0,240,255,0.2)',
        borderWidth: 1,
        cornerRadius: 8,
        titleFont: { family: "'JetBrains Mono', monospace", weight: '700' },
        bodyFont: { family: "'Inter', sans-serif" },
        padding: 10,
      }
    }
  };
}

/** Render Severity Distribution Donut */
function renderSeverityDonut(canvasId, data) {
  destroyChart('severity');
  const ctx = document.getElementById(canvasId);
  if (!ctx) return;

  const labels = ['Critical', 'High', 'Medium', 'Low'];
  const values = [
    data.CRITICAL || 0, data.HIGH || 0,
    data.MEDIUM || 0, data.LOW || 0
  ];
  const colors = ['#ff3e3e', '#ff8c00', '#ffd700', '#00cc66'];
  const hoverColors = ['#ff5c5c', '#ffa333', '#ffe033', '#33dd88'];

  chartInstances['severity'] = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: colors,
        hoverBackgroundColor: hoverColors,
        borderColor: '#0a0e17',
        borderWidth: 3,
        hoverBorderWidth: 0,
        borderRadius: 4,
        spacing: 2,
      }]
    },
    options: {
      ...getChartDefaults(),
      cutout: '68%',
      plugins: {
        ...getChartDefaults().plugins,
        legend: {
          ...getChartDefaults().plugins.legend,
          position: 'bottom',
        }
      }
    }
  });
}

/** Render CVE Timeline Area Chart */
function renderTimeline(canvasId, data) {
  destroyChart('timeline');
  const ctx = document.getElementById(canvasId);
  if (!ctx) return;

  const labels = data.map(d => formatShortDate(d.date));
  const values = data.map(d => d.count);

  chartInstances['timeline'] = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label: 'CVEs Published',
        data: values,
        borderColor: '#00f0ff',
        backgroundColor: 'rgba(0,240,255,0.08)',
        fill: true,
        tension: 0.4,
        borderWidth: 2,
        pointRadius: 3,
        pointBackgroundColor: '#00f0ff',
        pointBorderColor: '#0a0e17',
        pointBorderWidth: 2,
        pointHoverRadius: 6,
      }]
    },
    options: {
      ...getChartDefaults(),
      scales: {
        x: {
          grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
          ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 10 }, maxRotation: 45 }
        },
        y: {
          beginAtZero: true,
          grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
          ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 10 }, precision: 0 }
        }
      },
      plugins: {
        ...getChartDefaults().plugins,
        legend: { display: false },
      }
    }
  });
}

/** Render Top Vendors Horizontal Bar */
function renderVendorBar(canvasId, data) {
  destroyChart('vendors');
  const ctx = document.getElementById(canvasId);
  if (!ctx) return;

  const labels = data.map(d => d.vendor);
  const values = data.map(d => d.count);

  chartInstances['vendors'] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'CVEs',
        data: values,
        backgroundColor: [
          'rgba(124,58,237,0.7)', 'rgba(0,240,255,0.7)', 'rgba(59,130,246,0.7)',
          'rgba(255,62,62,0.5)', 'rgba(255,140,0,0.5)', 'rgba(0,204,102,0.5)',
          'rgba(255,215,0,0.5)', 'rgba(124,58,237,0.4)', 'rgba(0,240,255,0.4)',
          'rgba(59,130,246,0.4)',
        ],
        borderColor: 'transparent',
        borderRadius: 4,
        borderSkipped: false,
      }]
    },
    options: {
      ...getChartDefaults(),
      indexAxis: 'y',
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
          ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 10 }, precision: 0 }
        },
        y: {
          grid: { display: false },
          ticks: { color: '#94a3b8', font: { family: "'JetBrains Mono', monospace", size: 10 } }
        }
      },
      plugins: {
        ...getChartDefaults().plugins,
        legend: { display: false },
      }
    }
  });
}

/** Render Attack Vector Radar */
function renderAttackRadar(canvasId, data) {
  destroyChart('radar');
  const ctx = document.getElementById(canvasId);
  if (!ctx) return;

  chartInstances['radar'] = new Chart(ctx, {
    type: 'radar',
    data: {
      labels: ['Network', 'Adjacent', 'Local', 'Physical'],
      datasets: [{
        label: 'Attack Vectors',
        data: [
          data.NETWORK || 0, data.ADJACENT_NETWORK || 0,
          data.LOCAL || 0, data.PHYSICAL || 0
        ],
        borderColor: '#7c3aed',
        backgroundColor: 'rgba(124,58,237,0.15)',
        borderWidth: 2,
        pointBackgroundColor: '#7c3aed',
        pointBorderColor: '#0a0e17',
        pointBorderWidth: 2,
        pointRadius: 4,
        pointHoverRadius: 7,
      }]
    },
    options: {
      ...getChartDefaults(),
      scales: {
        r: {
          beginAtZero: true,
          grid: { color: 'rgba(255,255,255,0.06)' },
          angleLines: { color: 'rgba(255,255,255,0.06)' },
          pointLabels: { color: '#94a3b8', font: { family: "'JetBrains Mono', monospace", size: 11 } },
          ticks: { display: false }
        }
      },
      plugins: {
        ...getChartDefaults().plugins,
        legend: { display: false },
      }
    }
  });
}
