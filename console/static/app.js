"use strict";

// ORCA Phase 1.5b Read-Only Web Console.
// - Zero capture APIs (desktop window capture stays strictly in Tauri Rust).
// - Strict inert text rendering: creates DOM nodes with textContent only.
// - Bearer JWT lives strictly in memory (never localStorage or cookies).

(() => {
  let accessToken = "";
  let lookedUpDevice = null;

  const authStatus = document.getElementById("auth-status");
  const tokenInput = document.getElementById("token-input");
  const statusBanner = document.getElementById("status-banner");
  const deviceResult = document.getElementById("device-result");
  const deviceDetails = document.getElementById("device-details");
  const approveDeviceBtn = document.getElementById("approve-device-btn");
  const userCodeInput = document.getElementById("user-code-input");
  const deleteAccountConfirm = document.getElementById("delete-account-confirm");
  const sourcesList = document.getElementById("sources-list");
  const sourceDetail = document.getElementById("source-detail");
  const retentionDaysInput = document.getElementById("retention-days");
  const auditDaysInput = document.getElementById("audit-days");
  const retentionMeta = document.getElementById("retention-meta");
  const auditList = document.getElementById("audit-list");

  function setStatus(message) {
    statusBanner.textContent = message;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function confidenceBadge(conf) {
    if (conf === null || conf === undefined) {
      return makeEl("span", "badge badge-muted", "confidence: n/a");
    }
    const pct = Math.round(conf * 100);
    if (conf < 0.7) {
      return makeEl("span", "badge badge-low", "LOW OCR " + pct + "%");
    }
    return makeEl("span", "badge badge-ok", "OCR " + pct + "%");
  }

  async function apiFetch(path, options = {}) {
    if (!accessToken) {
      throw new Error("Connect with a Bearer access token first.");
    }
    const headers = Object.assign(
      { Authorization: "Bearer " + accessToken },
      options.headers || {}
    );
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 204) return null;
    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_err) {
        data = { detail: text };
      }
    }
    if (!resp.ok) {
      const msg = data && data.detail ? JSON.stringify(data.detail) : "HTTP " + resp.status;
      throw new Error(msg);
    }
    return data;
  }

  async function loadSources() {
    clearNode(sourcesList);
    const rows = await apiFetch("/v1/sources");
    if (!rows || rows.length === 0) {
      sourcesList.appendChild(makeEl("p", "hint", "No authorized sources found for this user."));
      return;
    }
    for (const src of rows) {
      const row = makeEl("div", "item-row");
      const meta = makeEl("div");
      meta.appendChild(makeEl("strong", "", src.title));
      meta.appendChild(makeEl("div", "hint", src.kind + " · id: " + src.id + (src.app_name ? " · " + src.app_name : "")));
      const actions = makeEl("div", "row");
      actions.appendChild(makeEl("span", src.granted ? "badge badge-ok" : "badge badge-muted", src.granted ? "granted" : "revoked"));
      const viewBtn = makeEl("button", "btn-secondary", "View");
      viewBtn.type = "button";
      viewBtn.addEventListener("click", () => {
        viewSource(src.id).catch((e) => setStatus("Error: " + e.message));
      });
      const delBtn = makeEl("button", "btn-danger", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => {
        deleteSource(src.id).catch((e) => setStatus("Error: " + e.message));
      });
      actions.append(viewBtn, delBtn);
      row.append(meta, actions);
      sourcesList.appendChild(row);
    }
  }

  async function viewSource(sourceId) {
    clearNode(sourceDetail);
    const detail = await apiFetch("/v1/sources/" + encodeURIComponent(sourceId));
    sourceDetail.appendChild(makeEl("div", "hint", detail.source.kind + " · " + detail.source.id));
    if (!detail.latest_extraction) {
      sourceDetail.appendChild(makeEl("p", "hint", "No extraction stored for this source."));
      return;
    }
    const ext = detail.latest_extraction;
    const header = makeEl("div", "row");
    header.appendChild(confidenceBadge(ext.avg_confidence));
    header.appendChild(makeEl("span", "badge badge-muted", "expires " + ext.expires_at));
    sourceDetail.appendChild(header);

    // Strictly inert text rendering of the C7 <untrusted_content> envelope.
    sourceDetail.appendChild(makeEl("pre", "envelope-box", ext.untrusted_envelope));

    const spanWrap = makeEl("div", "span-list");
    for (const sp of ext.spans || []) {
      const sRow = makeEl("div", "span-item");
      sRow.appendChild(confidenceBadge(sp.ocr_confidence));
      sRow.appendChild(makeEl("span", "hint", " [" + sp.char_start + ":" + sp.char_end + "] "));
      sRow.appendChild(makeEl("code", "", sp.text));
      spanWrap.appendChild(sRow);
    }
    sourceDetail.appendChild(spanWrap);
  }

  async function deleteSource(sourceId) {
    if (!window.confirm("Hard-delete source " + sourceId + " and all derived data?")) return;
    await apiFetch("/v1/sources/" + encodeURIComponent(sourceId), { method: "DELETE" });
    clearNode(sourceDetail);
    setStatus("Source hard-deleted.");
    await Promise.all([loadSources(), loadAudit()]);
  }

  async function loadRetention() {
    const pol = await apiFetch("/v1/retention");
    retentionDaysInput.value = String(pol.retention_days);
    auditDaysInput.value = String(pol.audit_retention_days);
    retentionMeta.textContent = "Updated: " + pol.updated_at;
  }

  async function saveRetention() {
    const pol = await apiFetch("/v1/retention", {
      method: "PUT",
      body: JSON.stringify({
        retention_days: Number(retentionDaysInput.value),
        audit_retention_days: Number(auditDaysInput.value),
      }),
    });
    retentionMeta.textContent = "Saved · updated: " + pol.updated_at;
    setStatus("Retention policy updated.");
  }

  async function loadAudit() {
    clearNode(auditList);
    const events = await apiFetch("/v1/audit");
    if (!events || events.length === 0) {
      auditList.appendChild(makeEl("p", "hint", "No audit events recorded."));
      return;
    }
    for (const evt of events) {
      const row = makeEl("div", "item-row");
      const info = makeEl("div");
      info.appendChild(makeEl("strong", "", evt.event_type));
      const boundsText = evt.captured_bounds ? " · bounds=" + JSON.stringify(evt.captured_bounds) : "";
      info.appendChild(
        makeEl("div", "hint", "source_ref=" + evt.source_ref + " · " + evt.timestamp + boundsText)
      );
      row.appendChild(info);
      row.appendChild(makeEl("span", "badge badge-warn", "client-attested"));
      auditList.appendChild(row);
    }
  }

  async function lookupDevice() {
    clearNode(deviceDetails);
    lookedUpDevice = null;
    approveDeviceBtn.disabled = true;
    const code = userCodeInput.value.trim().toUpperCase();
    const info = await apiFetch("/v1/auth/device/lookup?user_code=" + encodeURIComponent(code));
    lookedUpDevice = info;
    const box = makeEl("div", "span-item");
    box.appendChild(makeEl("div", "", "Device ID: " + info.device_id));
    box.appendChild(makeEl("div", "hint", "Requested: " + info.created_at + " · Expires: " + info.expires_at));
    deviceDetails.appendChild(box);
    approveDeviceBtn.disabled = false;
    deviceResult.textContent = "Verify the device ID above before confirming.";
  }

  async function decideDevice(approve) {
    const code = userCodeInput.value.trim().toUpperCase();
    if (approve) {
      if (!lookedUpDevice || lookedUpDevice.user_code !== code) {
        deviceResult.textContent = "Look up the device code first before approving.";
        return;
      }
      const ok = window.confirm(
        "Approve device '" + lookedUpDevice.device_id + "' requested at " + lookedUpDevice.created_at + "?"
      );
      if (!ok) return;
    }
    const res = await apiFetch("/v1/auth/device/verify", {
      method: "POST",
      body: JSON.stringify({ user_code: code, approve }),
      body: JSON.stringify({ user_code: code, approve, confirmed: approve }),
    });
    lookedUpDevice = null;
    approveDeviceBtn.disabled = true;
    clearNode(deviceDetails);
    deviceResult.textContent = "Device code status: " + res.status;
  }

  function clearDeviceLookup() {
    lookedUpDevice = null;
    approveDeviceBtn.disabled = true;
    clearNode(deviceDetails);
  }

  function resetSessionUi(statusLabel) {
    accessToken = "";
    tokenInput.value = "";
    userCodeInput.value = "";
    deleteAccountConfirm.value = "";
    deviceResult.textContent = "";
    retentionMeta.textContent = "";
    clearDeviceLookup();
    clearNode(sourcesList);
    clearNode(sourceDetail);
    clearNode(auditList);
    authStatus.className = "badge badge-muted";
    authStatus.textContent = statusLabel;
  }

  async function refreshAll() {
    await Promise.all([loadSources(), loadRetention(), loadAudit()]);
  }

  userCodeInput.addEventListener("input", () => {
    if (lookedUpDevice && lookedUpDevice.user_code !== userCodeInput.value.trim().toUpperCase()) {
      clearDeviceLookup();
      deviceResult.textContent = "Code changed — look up the device again before approving.";
    }
  });

  document.getElementById("connect-btn").addEventListener("click", async () => {
    accessToken = tokenInput.value.trim();
    tokenInput.value = "";
    if (!accessToken) {
      setStatus("Enter a Bearer access token.");
      return;
    }
    try {
      await refreshAll();
      authStatus.className = "badge badge-ok";
      authStatus.textContent = "Connected (memory only)";
      setStatus("Loaded authorized corpus.");
    } catch (err) {
      resetSessionUi("Signed out");
      setStatus("Connection failed: " + err.message);
    }
  });

  document.getElementById("signout-btn").addEventListener("click", () => {
    resetSessionUi("Signed out");
    setStatus("Signed out; token cleared from memory.");
  });

  document.getElementById("lookup-device-btn").addEventListener("click", () => {
    lookupDevice().catch((e) => { deviceResult.textContent = "Error: " + e.message; });
  });
  approveDeviceBtn.addEventListener("click", () => {
    decideDevice(true).catch((e) => { deviceResult.textContent = "Error: " + e.message; });
  });
  document.getElementById("deny-device-btn").addEventListener("click", () => {
    decideDevice(false).catch((e) => { deviceResult.textContent = "Error: " + e.message; });
  });
  document.getElementById("refresh-sources-btn").addEventListener("click", () => {
    loadSources().catch((e) => setStatus("Error: " + e.message));
  });
  document.getElementById("save-retention-btn").addEventListener("click", () => {
    saveRetention().catch((e) => setStatus("Error: " + e.message));
  });
  document.getElementById("refresh-audit-btn").addEventListener("click", () => {
    loadAudit().catch((e) => setStatus("Error: " + e.message));
  });
  document.getElementById("delete-account-btn").addEventListener("click", async () => {
    const confirmation = deleteAccountConfirm.value.trim();
    if (confirmation !== "DELETE MY ACCOUNT") {
      setStatus("Type DELETE MY ACCOUNT exactly to confirm account deletion.");
      return;
    }
    try {
      const res = await apiFetch("/v1/account", {
        method: "DELETE",
        body: JSON.stringify({ confirmation }),
      });
      resetSessionUi("Account deleted");
      setStatus("Account purged: " + JSON.stringify(res));
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });
})();
