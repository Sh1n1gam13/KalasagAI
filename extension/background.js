// ============================================
// KalasagAI — Background Service Worker
// Developed by: Brent Warren M. Morta
// Description: AI-powered protection against
//              scam and phishing sites.
//              Born in the Philippines. 🇵🇭
// ============================================

const KALASAG_API = 'http://127.0.0.1:8000';

// Safe sites we never check
const SAFE_DOMAINS = [
  'google.com', 'youtube.com', 'facebook.com',
  'gmail.com', 'github.com', 'stackoverflow.com',
  'wikipedia.org', 'localhost', '127.0.0.1',
  'chrome.google.com', 'accounts.google.com'
];

function isSafeDomain(url) {
  return SAFE_DOMAINS.some(domain => url.includes(domain));
}

// Check every site the user visits
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'loading') return;
  if (!tab.url) return;
  if (tab.url.startsWith('chrome://')) return;
  if (tab.url.startsWith('chrome-extension://')) return;
  if (isSafeDomain(tab.url)) return;

  try {
    const response = await fetch(`${KALASAG_API}/check-site`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: tab.url })
    });

    const result = await response.json();

    // Store last result for popup
    chrome.storage.local.set({ lastResult: result });

    // Show warning if suspicious
    if (result.action === 'BLOCK' || result.action === 'WARN') {

      // Make sure values are never empty
      const confidence = result.confidence || 'High';
      const reason = result.reason || 'Suspicious patterns detected by KalasagAI';
      const risk = result.risk_level || 'HIGH';
      const url = result.url || tab.url;

      const warningUrl = chrome.runtime.getURL(
  `warning.html?url=${encodeURIComponent(url)}&risk=${risk}&confidence=${confidence}&reason=${encodeURIComponent(reason)}`
);

      chrome.tabs.update(tabId, { url: warningUrl });
    }

  } catch (error) {
    console.log('KalasagAI: Check failed —', error);
  }
});

// Listen for messages from content script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'PAYMENT_FORM_DETECTED') {
    console.log('KalasagAI: Payment form detected on', message.url);

    // Auto check the site again since it has payment forms
    fetch(`${KALASAG_API}/check-site`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: message.url })
    })
    .then(res => res.json())
    .then(result => {
      chrome.storage.local.set({ lastResult: result });
    })
    .catch(err => console.log('KalasagAI: Payment check failed —', err));
  }
});