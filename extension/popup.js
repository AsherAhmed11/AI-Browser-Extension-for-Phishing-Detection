/**
 * PhishGuard — Popup Script
 * Handles URL scanning, API calls, result display, and scan history.
 */

const API_BASE = "http://localhost:5000";
const MAX_HISTORY = 20;

// ── DOM Elements ──────────────────────────────────────────────────────
const elements = {
  apiStatus: document.getElementById("apiStatus"),
  currentUrl: document.getElementById("currentUrl"),
  urlCard: document.getElementById("urlCard"),
  scanBtn: document.getElementById("scanBtn"),
  scanBtnText: document.getElementById("scanBtnText"),
  loadingContainer: document.getElementById("loadingContainer"),
  resultCard: document.getElementById("resultCard"),
  resultIconContainer: document.getElementById("resultIconContainer"),
  resultTitle: document.getElementById("resultTitle"),
  resultSubtitle: document.getElementById("resultSubtitle"),
  confidenceValue: document.getElementById("confidenceValue"),
  confidenceBar: document.getElementById("confidenceBar"),
  riskBadge: document.getElementById("riskBadge"),
  featuresGrid: document.getElementById("featuresGrid"),
  errorCard: document.getElementById("errorCard"),
  errorMessage: document.getElementById("errorMessage"),
  retryBtn: document.getElementById("retryBtn"),
  historyList: document.getElementById("historyList"),
  clearHistoryBtn: document.getElementById("clearHistoryBtn"),
};

let currentTabUrl = "";

// ── Initialize ────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  await checkApiHealth();
  await getCurrentTabUrl();
  await loadHistory();

  elements.scanBtn.addEventListener("click", scanCurrentUrl);
  elements.retryBtn.addEventListener("click", scanCurrentUrl);
  elements.clearHistoryBtn.addEventListener("click", clearHistory);
});

// ── Get Current Tab URL ───────────────────────────────────────────────
async function getCurrentTabUrl() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.url) {
      currentTabUrl = tab.url;
      elements.currentUrl.textContent = tab.url;
    } else {
      elements.currentUrl.textContent = "Unable to get URL";
    }
  } catch (err) {
    elements.currentUrl.textContent = "Unable to get URL";
    console.error("Error getting tab URL:", err);
  }
}

// ── Check API Health ──────────────────────────────────────────────────
async function checkApiHealth() {
  try {
    const response = await fetch(`${API_BASE}/health`, { method: "GET", signal: AbortSignal.timeout(3000) });
    const data = await response.json();
    if (data.status === "ok") {
      elements.apiStatus.className = "header-status online";
      elements.apiStatus.querySelector(".status-text").textContent = "Online";
    } else {
      setApiOffline();
    }
  } catch {
    setApiOffline();
  }
}

function setApiOffline() {
  elements.apiStatus.className = "header-status offline";
  elements.apiStatus.querySelector(".status-text").textContent = "Offline";
}

// ── Scan URL ──────────────────────────────────────────────────────────
async function scanCurrentUrl() {
  if (!currentTabUrl || currentTabUrl.startsWith("chrome://") || currentTabUrl.startsWith("about:")) {
    showError("Cannot scan browser internal pages.");
    return;
  }

  showLoading();

  try {
    const response = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: currentTabUrl }),
      signal: AbortSignal.timeout(10000),
    });

    const data = await response.json();

    if (!response.ok) {
      showError(data.error || `Server error (${response.status})`);
      return;
    }

    displayResult(data);
    await addToHistory(data);

    // Notify background script
    try {
      chrome.runtime.sendMessage({ type: "SCAN_RESULT", data });
    } catch {}

  } catch (err) {
    if (err.name === "AbortError" || err.name === "TimeoutError") {
      showError("Request timed out. Is the API server running?");
    } else {
      showError("Failed to connect to API. Make sure the server is running on localhost:5000.");
    }
  }
}

// ── Display Result ────────────────────────────────────────────────────
function displayResult(data) {
  elements.loadingContainer.style.display = "none";
  elements.errorCard.style.display = "none";
  elements.resultCard.style.display = "block";

  const risk = data.risk_level || "low";
  const isPhishing = data.is_phishing;
  const confidence = Math.round((data.confidence || 0) * 100);

  // Set result card class
  elements.resultCard.className = "result-card";
  if (risk === "high") {
    elements.resultCard.classList.add("danger");
    elements.resultIconContainer.innerHTML = "🚨";
    elements.resultTitle.textContent = "Phishing Detected!";
    elements.resultSubtitle.textContent = "This website appears to be malicious";
  } else if (risk === "medium") {
    elements.resultCard.classList.add("warning");
    elements.resultIconContainer.innerHTML = "⚠️";
    elements.resultTitle.textContent = "Suspicious URL";
    elements.resultSubtitle.textContent = "Exercise caution with this website";
  } else {
    elements.resultCard.classList.add("safe");
    elements.resultIconContainer.innerHTML = "✅";
    elements.resultTitle.textContent = "Looks Safe";
    elements.resultSubtitle.textContent = "No phishing indicators detected";
  }

  // Animate confidence
  elements.confidenceValue.textContent = `${confidence}%`;
  setTimeout(() => {
    elements.confidenceBar.style.width = `${confidence}%`;
  }, 100);

  // Risk badge
  elements.riskBadge.textContent = `${risk} risk`;
  elements.riskBadge.className = "risk-badge";

  // Populate features
  if (data.features_extracted) {
    const grid = elements.featuresGrid;
    grid.innerHTML = "";
    const featureLabels = {
      url_length: "URL Length",
      num_dots: "Dots",
      has_ip_address: "IP Address",
      has_at_symbol: "@ Symbol",
      has_double_slash: "// Redirect",
      has_hyphen: "Hyphen",
      num_subdomains: "Subdomains",
      is_https: "HTTPS",
      has_suspicious_tld: "Suspicious TLD",
      url_entropy: "Entropy",
      special_char_count: "Special Chars",
      has_phishing_keyword: "Phishing Keyword",
      digit_ratio: "Digit Ratio",
    };
    for (const [key, value] of Object.entries(data.features_extracted)) {
      if (key === "domain_age") continue;
      const item = document.createElement("div");
      item.className = "feature-item";
      item.innerHTML = `<span class="feature-name">${featureLabels[key] || key}</span><span class="feature-value">${typeof value === "number" ? (Number.isInteger(value) ? value : value.toFixed(3)) : value}</span>`;
      grid.appendChild(item);
    }
  }
}

// ── Show Loading ──────────────────────────────────────────────────────
function showLoading() {
  elements.scanBtn.disabled = true;
  elements.scanBtnText.textContent = "Scanning...";
  elements.resultCard.style.display = "none";
  elements.errorCard.style.display = "none";
  elements.loadingContainer.style.display = "flex";
}

// ── Show Error ────────────────────────────────────────────────────────
function showError(message) {
  elements.loadingContainer.style.display = "none";
  elements.resultCard.style.display = "none";
  elements.errorCard.style.display = "flex";
  elements.errorMessage.textContent = message;
  elements.scanBtn.disabled = false;
  elements.scanBtnText.textContent = "Scan This Page";
}

// ── History Management ────────────────────────────────────────────────
async function loadHistory() {
  try {
    const result = await chrome.storage.local.get("scanHistory");
    const history = result.scanHistory || [];
    renderHistory(history);
  } catch {
    renderHistory([]);
  }
}

async function addToHistory(data) {
  try {
    const result = await chrome.storage.local.get("scanHistory");
    let history = result.scanHistory || [];
    history.unshift({
      url: data.url,
      risk_level: data.risk_level,
      is_phishing: data.is_phishing,
      confidence: data.confidence,
      timestamp: Date.now(),
    });
    history = history.slice(0, MAX_HISTORY);
    await chrome.storage.local.set({ scanHistory: history });
    renderHistory(history);
    elements.scanBtn.disabled = false;
    elements.scanBtnText.textContent = "Scan This Page";
  } catch {}
}

function renderHistory(history) {
  if (!history.length) {
    elements.historyList.innerHTML = '<p class="history-empty">No scans yet</p>';
    return;
  }
  elements.historyList.innerHTML = history.map((item) => {
    const riskClass = item.risk_level === "high" ? "danger" : item.risk_level === "medium" ? "warning" : "safe";
    let displayUrl;
    try { displayUrl = new URL(item.url).hostname; } catch { displayUrl = item.url; }
    return `<div class="history-item"><span class="history-dot ${riskClass}"></span><span class="history-url" title="${item.url}">${displayUrl}</span><span class="history-risk ${riskClass}">${item.risk_level}</span></div>`;
  }).join("");
}

async function clearHistory() {
  try {
    await chrome.storage.local.set({ scanHistory: [] });
    renderHistory([]);
  } catch {}
}
