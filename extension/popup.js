"use strict";

// ORCA Chrome MV3 Popup (C1, C2, C11, C7 compliant).
// - Runs ONLY on explicit click of "Capture This Tab".
// - Zero background service workers, zero onUpdated auto-read, zero timers.
// - Never clicks, types, sends, or mutates any page content (read-only).

(() => {
  const backendInput = document.getElementById("backend-url");
  const tokenInput = document.getElementById("token-input");
  const statusEl = document.getElementById("status");
  const captureBtn = document.getElementById("capture-tab-btn");

  function setStatus(msg) {
    statusEl.textContent = String(msg);
  }

  function buildLineSpans(text) {
    const spans = [];
    let offset = 0;
    const lines = text.split(/(\r?\n)/);
    for (let i = 0; i < lines.length; i++) {
      const part = lines[i];
      if (part === "\n" || part === "\r\n") {
        offset += part.length;
        continue;
      }
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        const leading = part.indexOf(trimmed);
        const start = offset + leading;
        spans.push({
          text: trimmed,
          char_start: start,
          char_end: start + trimmed.length,
          bbox: null,
          ocr_confidence: null,
        });
      }
      offset += part.length;
    }
    return spans;
  }

  // Injected function: strictly read-only text snapshot of the active tab.
  function readActiveTabText() {
    const bodyText = document.body ? document.body.innerText : "";
    return {
      title: document.title || location.hostname || "Untitled Tab",
      url: location.origin + location.pathname,
      text: bodyText.slice(0, 200000),
    };
  }

  function isAllowedBackendUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === "https:") return true;
      if (
        parsed.protocol === "http:" &&
        (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1")
      ) {
        return true;
      }
      return false;
    } catch (_err) {
      return false;
    }
  }

  captureBtn.addEventListener("click", async () => {
    const baseUrl = backendInput.value.trim().replace(/\/+$/, "");
    const token = tokenInput.value.trim();
    if (!baseUrl || !token) {
      setStatus("Enter backend URL and 15-min Bearer token first.");
      return;
    }
    if (!isAllowedBackendUrl(baseUrl)) {
      setStatus("Refusing insecure URL: use https:// (or loopback http://127.0.0.1).");
      return;
    }
    setStatus("Reading active tab...");
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || typeof tab.id !== "number") {
        throw new Error("No active tab found.");
      }
      const [injected] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: readActiveTabText,
      });
      const snap = injected && injected.result;
      if (!snap || !snap.text || !snap.text.trim()) {
        throw new Error("Active tab returned empty text.");
      }
      const headers = {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      };
      const syncResp = await fetch(baseUrl + "/v1/sources/sync", {
        method: "POST",
        headers,
        body: JSON.stringify({
          sources: [
            {
              external_id: "tab:" + snap.url,
              kind: "browser_tab",
              title: snap.title,
              app_name: "Chrome",
              granted: true,
            },
          ],
        }),
      });
      if (!syncResp.ok) throw new Error("Sync failed: HTTP " + syncResp.status);
      const [source] = await syncResp.json();

      const extResp = await fetch(baseUrl + "/v1/sources/" + encodeURIComponent(source.id) + "/extract", {
        method: "POST",
        headers,
        body: JSON.stringify({
          extraction_text: snap.text,
          spans: buildLineSpans(snap.text),
        }),
      });
      if (!extResp.ok) throw new Error("Extract failed: HTTP " + extResp.status);
      setStatus("Saved '" + snap.title + "' (read-only).");
    } catch (err) {
      setStatus("Error: " + err.message);
    }
  });
})();
