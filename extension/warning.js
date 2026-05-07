// KalasagAI — Warning Page Script
// Developed by: Brent Warren M. Morta 🇵🇭

function getParam(name) {
  try {
    const urlParams = new URLSearchParams(window.location.search);
    const value = urlParams.get(name);
    if (!value) return null;
    // Try decoding, if it fails return raw value
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  } catch {
    return null;
  }
}

const siteUrl    = getParam('url')        || 'Unknown site';
const risk       = getParam('risk')       || 'HIGH';
const confidence = getParam('confidence') || 'High';
const reason     = getParam('reason')     || 'Suspicious patterns detected by KalasagAI';

// Populate the page
document.getElementById('site-url').textContent       = siteUrl;
document.getElementById('reason-text').textContent    = reason;
document.getElementById('confidence-val').textContent = confidence;

// Set risk badge color
const badge = document.getElementById('risk-badge');
if (risk === 'HIGH') {
  badge.textContent = '🔴 HIGH RISK';
} else {
  badge.textContent = '🟡 MEDIUM RISK';
  badge.style.background  = '#2a1f00';
  badge.style.color       = '#ffd700';
  badge.style.borderColor = '#ffd70040';
}

// Block button
function blockSite() {
  fetch('http://127.0.0.1:8000/block-site', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: siteUrl })
  }).then(() => {
    window.history.go(-2);
  }).catch(() => {
    window.history.go(-2);
  });
}

// Go back button
function goBack() {
  window.history.go(-2);
}

// Attach button events
document.getElementById('btn-block').addEventListener('click', blockSite);
document.getElementById('btn-proceed').addEventListener('click', goBack);
// Continue to site anyway (false positive)
function continueToSite() {
  if (confirm("⚠️ Are you sure? This site may be dangerous.\n\nOnly continue if you trust this site.")) {
    // Report as false positive to API
    fetch('http://127.0.0.1:8000/false-positive', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: siteUrl })
    }).catch(() => {});

    // Navigate to the actual site
    window.location.href = siteUrl;
  }
}

// Attach continue button
document.getElementById('btn-continue').addEventListener('click', continueToSite);