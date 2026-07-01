/**
 * PhishGuard — Background Service Worker
 * Handles auto-scanning on navigation, badge management, and result caching.
 */

const API_BASE = "http://localhost:5000";
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes cache

// In-memory result cache
const resultCache = new Map();

// ── Listen for tab updates (auto-scan on navigation) ──────────────────
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    // Skip browser internal pages
    if (tab.url.startsWith("chrome://") || tab.url.startsWith("about:") || 
        tab.url.startsWith("chrome-extension://") || tab.url.startsWith("edge://")) {
      return;
    }

    // Check cache first
    const cached = resultCache.get(tab.url);
    if (cached && Date.now() - cached.timestamp < CACHE_TTL) {
      updateBadge(tabId, cached.data.risk_level);
      return;
    }

    // Auto-scan the URL
    try {
      const response = await fetch(`${API_BASE}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: tab.url }),
        signal: AbortSignal.timeout(5000),
      });

      if (response.ok) {
        const data = await response.json();
        resultCache.set(tab.url, { data, timestamp: Date.now() });
        updateBadge(tabId, data.risk_level);

        // Notify content script if phishing detected
        if (data.is_phishing || data.risk_level === "high") {
          try {
            chrome.tabs.sendMessage(tabId, {
              type: "PHISHING_DETECTED",
              data: data,
            });
          } catch {}
        }
      }
    } catch {
      // API not available, clear badge
      chrome.action.setBadgeText({ text: "", tabId });
    }
  }
});

// ── Update extension badge ────────────────────────────────────────────
function updateBadge(tabId, riskLevel) {
  const badges = {
    low: { text: "✓", color: "#10b981" },
    medium: { text: "!", color: "#f59e0b" },
    high: { text: "✗", color: "#ef4444" },
  };

  const badge = badges[riskLevel] || badges.low;
  chrome.action.setBadgeText({ text: badge.text, tabId });
  chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId });
}

// ── Listen for messages from popup ────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SCAN_RESULT" && message.data) {
    const data = message.data;
    resultCache.set(data.url, { data, timestamp: Date.now() });

    // Update badge on current tab
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        updateBadge(tabs[0].id, data.risk_level);
      }
    });
  }

  if (message.type === "GET_CACHED_RESULT") {
    const cached = resultCache.get(message.url);
    sendResponse(cached ? cached.data : null);
    return true;
  }
});

// ── Cleanup old cache entries periodically ────────────────────────────
setInterval(() => {
  const now = Date.now();
  for (const [url, entry] of resultCache) {
    if (now - entry.timestamp > CACHE_TTL) {
      resultCache.delete(url);
    }
  }
}, 60000);

console.log("[PhishGuard] Background service worker initialized.");
