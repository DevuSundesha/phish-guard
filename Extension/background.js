const API_BASE = "http://127.0.0.1:5000";

async function checkUrl(url) {
  try {
    const r = await fetch(`${API_BASE}/check?url=` + encodeURIComponent(url));
    const j = await r.json();
    return j;
  } catch (err) {
    return { verdict: "error" };
  }
}

function setBadge(tabId, verdict) {
  let text = "", color = "#777";
  if (verdict === "safe") { text = "OK"; color = "#2e7d32"; }
  else if (verdict === "suspicious") { text = "!"; color = "#f57c00"; }
  else if (verdict === "phishing") { text = "X"; color = "#c62828"; }
  else { text = "?"; color = "#757575"; }

  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url && /^https?:/i.test(tab.url)) {
    checkUrl(tab.url).then(result => setBadge(tabId, result.verdict));
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId);
  if (tab.url && /^https?:/i.test(tab.url)) {
    const res = await checkUrl(tab.url);
    setBadge(tabId, res.verdict);
  }
});
