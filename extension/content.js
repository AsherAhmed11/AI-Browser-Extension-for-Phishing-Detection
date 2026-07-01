/**
 * PhishGuard — Content Script
 * Injects a warning banner on pages detected as phishing.
 * Communicates with background script via message passing.
 */

(() => {
  let bannerInjected = false;

  // Listen for messages from background script
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "PHISHING_DETECTED" && message.data) {
      injectWarningBanner(message.data);
    }
  });

  /**
   * Inject a warning banner at the top of the page
   */
  function injectWarningBanner(data) {
    if (bannerInjected) return;
    bannerInjected = true;

    const risk = data.risk_level || "high";
    const confidence = Math.round((data.confidence || 0) * 100);

    // Create banner element
    const banner = document.createElement("div");
    banner.id = "phishguard-warning-banner";

    const isHigh = risk === "high";
    const bgColor = isHigh ? "#dc2626" : "#d97706";
    const emoji = isHigh ? "🚨" : "⚠️";
    const title = isHigh ? "Phishing Alert!" : "Suspicious Website";
    const subtitle = isHigh
      ? "PhishGuard AI has detected this website as potentially malicious."
      : "PhishGuard AI has flagged this website as suspicious. Proceed with caution.";

    banner.innerHTML = `
      <div style="
        position: fixed;
        top: 0;
        left: 0;
        right: 0;
        z-index: 2147483647;
        background: linear-gradient(135deg, ${bgColor} 0%, ${isHigh ? '#991b1b' : '#92400e'} 100%);
        color: white;
        padding: 12px 20px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
        box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        animation: phishguardSlideDown 0.4s ease;
      " id="phishguard-banner-inner">
        <div style="display: flex; align-items: center; gap: 12px; flex: 1;">
          <span style="font-size: 24px;">${emoji}</span>
          <div>
            <div style="font-size: 14px; font-weight: 700; margin-bottom: 2px;">
              ${title} <span style="font-size: 11px; opacity: 0.8; font-weight: 400;">(${confidence}% confidence)</span>
            </div>
            <div style="font-size: 12px; opacity: 0.9; font-weight: 400;">${subtitle}</div>
          </div>
        </div>
        <button id="phishguard-dismiss" style="
          background: rgba(255,255,255,0.2);
          border: 1px solid rgba(255,255,255,0.3);
          color: white;
          padding: 6px 16px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 12px;
          font-weight: 600;
          font-family: inherit;
          white-space: nowrap;
          transition: background 0.2s;
        ">Dismiss</button>
      </div>
    `;

    // Add animation style
    const style = document.createElement("style");
    style.textContent = `
      @keyframes phishguardSlideDown {
        from { transform: translateY(-100%); opacity: 0; }
        to { transform: translateY(0); opacity: 1; }
      }
      #phishguard-dismiss:hover {
        background: rgba(255,255,255,0.35) !important;
      }
    `;

    document.documentElement.appendChild(style);
    document.documentElement.appendChild(banner);

    // Push page content down
    document.body.style.marginTop = "56px";

    // Dismiss handler
    const dismissBtn = document.getElementById("phishguard-dismiss");
    if (dismissBtn) {
      dismissBtn.addEventListener("click", () => {
        banner.remove();
        style.remove();
        document.body.style.marginTop = "";
        bannerInjected = false;
      });
    }
  }
})();
