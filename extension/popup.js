// Load last checked site result
chrome.storage.local.get(['lastResult'], function(data) {
  if (data.lastResult) {
    const result = data.lastResult;
    const urlEl = document.getElementById('last-url');
    const riskEl = document.getElementById('last-risk');

    // Truncate long URLs
    const url = result.url || 'Unknown';
    urlEl.textContent = url.length > 40 ? url.substring(0, 40) + '...' : url;

    // Show risk level with color
    const risk = result.risk_level || 'LOW';
    if (risk === 'HIGH') {
      riskEl.textContent = '🔴 HIGH RISK — Blocked';
      riskEl.className = 'last-risk risk-high';
    } else if (risk === 'MEDIUM') {
      riskEl.textContent = '🟡 MEDIUM RISK — Warning shown';
      riskEl.className = 'last-risk risk-warn';
    } else {
      riskEl.textContent = '🟢 SAFE — No threats detected';
      riskEl.className = 'last-risk risk-safe';
    }
  }
});