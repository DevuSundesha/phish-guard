// popup.js (updated)
// Assumes popup.html includes elements with IDs: url, result, details, checkBtn, probBar, probText
const API_BASE = 'http://127.0.0.1:5000';
const urlEl = document.getElementById('url');
const resultEl = document.getElementById('result');
const detailsEl = document.getElementById('details');
const btn = document.getElementById('checkBtn');
const probBar = document.getElementById('probBar');
const probText = document.getElementById('probText');

async function getCurrentTabUrl() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs.length > 0) return tabs[0].url || '';
  } catch (err) {
    console.error('tabs.query error', err);
  }
  return '';
}

function showResult(verdict, prob) {
  // verdict: 'safe' | 'suspicious' | 'phishing' | other
  // prob: 0..1 (float)
  // reset classes
  resultEl.className = 'verdict ' + (verdict || 'neutral');

  if (verdict === 'safe') {
    resultEl.textContent = '✅ SAFE';
  } else if (verdict === 'suspicious') {
    resultEl.textContent = '⚠️ SUSPICIOUS';
  } else if (verdict === 'phishing') {
    resultEl.textContent = '🚫 PHISHING';
  } else {
    resultEl.textContent = '—';
  }

  // probability UI (expect 0..1). clamp and fallback to 0
  const pct = Math.max(0, Math.min(100, Math.round((prob || 0) * 100)));
  if (probBar) probBar.style.width = pct + '%';
  if (probText) probText.textContent = pct + '%';

  // details text
  detailsEl.innerText = `Probability (phishing): ${pct}%`;
}

async function runCheck() {
  resultEl.textContent = 'Checking...';
  detailsEl.textContent = '';
  // reset bar
  if (probBar) probBar.style.width = '0%';
  if (probText) probText.textContent = '0%';

  const url = await getCurrentTabUrl();
  urlEl.innerHTML = `URL: <i>${url}</i>`;

  if (!url) {
    resultEl.textContent = 'No active tab URL';
    return;
  }

  try {
    const resp = await fetch(`${API_BASE}/check?url=` + encodeURIComponent(url));
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    const json = await resp.json();

    // show result using the new UI
    showResult(json.verdict, json.prob_phishing);

  } catch (e) {
    resultEl.className = 'verdict neutral';
    resultEl.textContent = 'Error connecting to API';
    // show friendly error in details
    detailsEl.innerText = String(e);
    console.error('Fetch error:', e);
  }
}

btn.addEventListener('click', runCheck);

// on popup open show current tab url and optionally auto-check
(async () => {
  const url = await getCurrentTabUrl();
  urlEl.innerHTML = `URL: <i>${url}</i>`;
  // Optional: auto-run check when popup opens - uncomment next line to enable
  // if (url) runCheck();
})();
