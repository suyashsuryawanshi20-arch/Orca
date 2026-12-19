"use strict";

// ORCA Phase 2 Read-Only Workspace App.
// - Memory-only session tokens (never localStorage or cookies).
// - Zero capture APIs (desktop window capture stays in Tauri Rust).
// - Strictly inert DOM construction (createElement + textContent only).

(() => {
  let accessToken = "";
  let refreshToken = "";
  let deviceId = "web-app";
  let displayName = "";

  const signinView = document.getElementById("signin-view");
  const workspaceView = document.getElementById("workspace-view");
  const signinForm = document.getElementById("signin-form");
  const signinName = document.getElementById("signin-name");
  const signinEmail = document.getElementById("signin-email");
  const signinError = document.getElementById("signin-error");
  const userBadge = document.getElementById("user-badge");
  const statusPill = document.getElementById("status-pill");
  const toastBar = document.getElementById("toast-bar");
  const sourceCount = document.getElementById("source-count");
  const sourcesList = document.getElementById("sources-list");
  const chatMessages = document.getElementById("chat-messages");
  const askForm = document.getElementById("ask-form");
  const questionInput = document.getElementById("question-input");
  const inspectorBody = document.getElementById("inspector-body");
  const fileUploadInput = document.getElementById("file-upload-input");

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(msg) {
    toastBar.textContent = msg;
    toastBar.classList.remove("hidden");
  }

  function setBusy(busy, label) {
    statusPill.textContent = label || (busy ? "Working..." : "Ready");
    statusPill.className = busy ? "pill pill-warn" : "pill pill-safe";
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (accessToken) headers.Authorization = "Bearer " + accessToken;
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 204) return null;
    const raw = await resp.text();
    let data = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch (_e) {
        data = { detail: raw };
      }
    }
    if (!resp.ok) {
      const msg = data && data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : "HTTP " + resp.status;
      throw new Error(msg);
    }
    return data;
  }

  function kindLabel(kind) {
    if (kind === "desktop_window") return "Window";
    if (kind === "desktop_file") return "File";
    return "Tab";
  }

  function renderHighlightedText(container, fullText, charStart, charEnd) {
    const pre = el("pre", "source-pre");
    if (
      typeof charStart === "number" &&
      typeof charEnd === "number" &&
      charStart >= 0 &&
      charEnd <= fullText.length &&
      charEnd > charStart
    ) {
      pre.appendChild(document.createTextNode(fullText.slice(0, charStart)));
      pre.appendChild(el("mark", "cit-mark", fullText.slice(charStart, charEnd)));
      pre.appendChild(document.createTextNode(fullText.slice(charEnd)));
    } else {
      pre.textContent = fullText;
    }
    container.appendChild(pre);
  }

  async function inspectSource(sourceId, highlightStart, highlightEnd) {
    clearNode(inspectorBody);
    inspectorBody.appendChild(el("p", "muted-sm", "Loading source..."));
    try {
      const detail = await apiFetch("/v1/sources/" + encodeURIComponent(sourceId));
      clearNode(inspectorBody);
      inspectorBody.appendChild(el("strong", "", detail.source.title));
      const meta = el("div", "inspector-meta");
      meta.appendChild(el("span", "pill pill-muted", kindLabel(detail.source.kind)));
      if (!detail.latest_extraction) {
        inspectorBody.appendChild(meta);
        inspectorBody.appendChild(el("p", "muted-sm", "No extraction stored (or expired past retention)."));
        return;
      }
      const ext = detail.latest_extraction;
      if (ext.avg_confidence !== null && ext.avg_confidence !== undefined) {
        const pct = Math.round(ext.avg_confidence * 100);
        meta.appendChild(
          el("span", ext.avg_confidence < 0.7 ? "pill pill-danger" : "pill pill-safe", "OCR " + pct + "%")
        );
      }
      meta.appendChild(el("span", "pill pill-muted", "expires " + ext.expires_at.slice(0, 10)));
      inspectorBody.appendChild(meta);
      inspectorBody.appendChild(el("div", "muted-sm", "Untrusted source content (rendered as inert text):"));
      renderHighlightedText(inspectorBody, ext.extraction_text, highlightStart, highlightEnd);
      if (typeof highlightStart === "number" && typeof highlightEnd === "number") {
        inspectorBody.appendChild(el("div", "muted-sm", "Exact cited span offset: [" + highlightStart + ":" + highlightEnd + "]"));
      }
    } catch (err) {
      clearNode(inspectorBody);
      inspectorBody.appendChild(el("p", "error-text", "Failed to load source: " + err.message));
    }
  }

  async function deleteSource(sourceId, title) {
    if (!window.confirm("Permanently delete '" + title + "' and all derived data?")) return;
    try {
      await apiFetch("/v1/sources/" + encodeURIComponent(sourceId), { method: "DELETE" });
      showToast("Deleted '" + title + "'.");
      clearNode(inspectorBody);
      await loadSources();
    } catch (err) {
      showToast("Delete failed: " + err.message);
    }
  }

  async function loadSources() {
    clearNode(sourcesList);
    const rows = await apiFetch("/v1/sources");
    sourceCount.textContent = String(rows.length);
    if (rows.length === 0) {
      sourcesList.appendChild(el("p", "muted-sm", "No sources yet. Click Load Sample Sources or Import Text File."));
      return;
    }
    for (const src of rows) {
      const card = el("div", "source-item");
      const titleBtn = el("button", "source-title-btn", src.title);
      titleBtn.type = "button";
      titleBtn.addEventListener("click", () => {
        inspectSource(src.id, null, null);
      });
      const meta = el("div", "source-meta");
      meta.appendChild(el("span", "pill pill-muted", kindLabel(src.kind)));
      const delBtn = el("button", "btn-danger-sm", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteSource(src.id, src.title));
      meta.appendChild(delBtn);
      card.append(titleBtn, meta);
      sourcesList.appendChild(card);
    }
  }

  function appendAnswerMessage(res) {
    const bubble = el("div", "msg msg-orca");
    const badgeRow = el("div", "inspector-meta");
    badgeRow.appendChild(
      el("span", res.abstained ? "pill pill-warn" : "pill pill-safe", res.abstained ? "Abstained (no match)" : "Grounded Answer")
    );
    badgeRow.appendChild(el("span", "pill pill-muted", res.sources_searched + " source(s) searched"));
    if (res.prompt_injections_detected > 0) {
      badgeRow.appendChild(el("span", "pill pill-danger", "Injection Neutralized"));
    }
    bubble.appendChild(badgeRow);
    bubble.appendChild(el("p", "msg-text", res.answer));

    if (res.warnings && res.warnings.length > 0) {
      const alertList = el("div", "alert-list");
      for (const w of res.warnings) {
        alertList.appendChild(el("div", "alert-box", w));
      }
      bubble.appendChild(alertList);
    }

    if (res.citations && res.citations.length > 0) {
      const citRow = el("div", "citation-row");
      res.citations.forEach((cit, idx) => {
        const label = "[" + (idx + 1) + "] " + cit.title + (cit.low_ocr_confidence ? " (LOW OCR)" : "");
        const btn = el("button", "cit-btn", label);
        btn.type = "button";
        btn.addEventListener("click", () => {
          inspectSource(cit.source_id, cit.char_start, cit.char_end);
        });
        citRow.appendChild(btn);
      });
      bubble.appendChild(citRow);
      // Automatically open top citation in inspector
      const top = res.citations[0];
      inspectSource(top.source_id, top.char_start, top.char_end);
    }

    chatMessages.appendChild(bubble);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }

  async function askQuestion(question) {
    const clean = question.trim();
    if (clean.length < 2) return;
    chatMessages.appendChild(el("div", "msg msg-user", clean));
    chatMessages.scrollTop = chatMessages.scrollHeight;
    questionInput.value = "";
    setBusy(true, "Searching...");
    try {
      const res = await apiFetch("/v1/ask", {
        method: "POST",
        body: JSON.stringify({ question: clean, max_citations: 4 }),
      });
      appendAnswerMessage(res);
      setBusy(false, "Ready");
    } catch (err) {
      const errBox = el("div", "msg msg-orca");
      errBox.appendChild(el("p", "error-text", "Could not answer: " + err.message));
      chatMessages.appendChild(errBox);
      setBusy(false, "Error");
    }
  }

  signinForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    signinError.textContent = "";
    try {
      const res = await apiFetch("/v1/auth/session", {
        method: "POST",
        body: JSON.stringify({
          display_name: signinName.value.trim(),
          email: signinEmail.value.trim(),
          device_id: deviceId,
        }),
      });
      accessToken = res.access_token;
      refreshToken = res.refresh_token;
      displayName = res.display_name;
      userBadge.textContent = displayName + " (" + res.user_id + ")";
      signinView.classList.add("hidden");
      workspaceView.classList.remove("hidden");
      setBusy(false, "Ready");
      await loadSources();
    } catch (err) {
      signinError.textContent = "Sign-in failed: " + err.message;
    }
  });

  document.getElementById("seed-demo-btn").addEventListener("click", async () => {
    setBusy(true, "Loading...");
    try {
      const res = await apiFetch("/v1/demo/seed", { method: "POST" });
      await loadSources();
      showToast("Loaded " + res.loaded + " sample sources (S1–S5, S7). Click any prompt chip to test ORCA!");
      setBusy(false, "Ready");
    } catch (err) {
      showToast("Could not load sample sources: " + err.message);
      setBusy(false, "Error");
    }
  });

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  fileUploadInput.addEventListener("change", async () => {
    const file = fileUploadInput.files && fileUploadInput.files[0];
    if (!file) return;
    setBusy(true, "Importing...");
    try {
      const lowerName = file.name.toLowerCase();
      if (lowerName.endsWith(".xlsx") || lowerName.endsWith(".docx") || lowerName.endsWith(".csv")) {
        const buf = await file.arrayBuffer();
        const b64 = arrayBufferToBase64(buf);
        const res = await apiFetch("/v1/sources/import-office", {
          method: "POST",
          body: JSON.stringify({ filename: file.name, content_base64: b64 }),
        });
        showToast("Imported Office file '" + file.name + "' (" + res.spans.length + " cited lines, read-only).");
      } else {
        const content = await file.text();
        await apiFetch("/v1/sources/import-file", {
          method: "POST",
          body: JSON.stringify({ filename: file.name, content }),
        });
        showToast("Imported '" + file.name + "' (read-only, wrapped as untrusted data).");
      }
      await loadSources();
      setBusy(false, "Ready");
    } catch (err) {
      showToast("Import failed: " + err.message);
      setBusy(false, "Error");
    } finally {
      fileUploadInput.value = "";
    }
  });

  document.getElementById("scan-patterns-btn").addEventListener("click", async () => {
    setBusy(true, "Analyzing...");
    try {
      const data = await apiFetch("/v1/claims");
      const bubble = el("div", "msg msg-orca");
      const badges = el("div", "inspector-meta");
      badges.appendChild(el("span", "pill pill-safe", "Patterns & Claims"));
      badges.appendChild(el("span", "pill pill-muted", data.sources_analyzed + " source(s)"));
      badges.appendChild(el("span", "pill pill-muted", data.counts.table_row + " table rows"));
      badges.appendChild(el("span", "pill pill-muted", data.counts.currency + " amounts"));
      badges.appendChild(el("span", "pill pill-muted", data.counts.date + " dates"));
      if (data.counts.low_ocr_warning > 0) {
        badges.appendChild(el("span", "pill pill-danger", data.counts.low_ocr_warning + " low OCR"));
      }
      if (data.counts.injection_warning > 0) {
        badges.appendChild(el("span", "pill pill-danger", data.counts.injection_warning + " injection blocked"));
      }
      bubble.appendChild(badges);

      if (data.sheets_detected && data.sheets_detected.length > 0) {
        bubble.appendChild(el("p", "msg-text", "Excel sheets detected: " + data.sheets_detected.join(", ")));
      }
      if (data.conflicts && data.conflicts.length > 0) {
        const list = el("div", "alert-list");
        for (const c of data.conflicts) {
          list.appendChild(el("div", "alert-box", "Conflict: " + c.message));
        }
        bubble.appendChild(list);
      }
      if (data.claims && data.claims.length > 0) {
        const citRow = el("div", "citation-row");
        for (const cl of data.claims.slice(0, 12)) {
          const btn = el("button", "cit-btn", cl.pattern_type + ": " + cl.value);
          btn.type = "button";
          btn.addEventListener("click", () => inspectSource(cl.source_id, cl.char_start, cl.char_end));
          citRow.appendChild(btn);
        }
        bubble.appendChild(citRow);
      } else {
        bubble.appendChild(el("p", "muted-sm", "No structured patterns found yet."));
      }
      chatMessages.appendChild(bubble);
      chatMessages.scrollTop = chatMessages.scrollHeight;
      setBusy(false, "Ready");
    } catch (err) {
      showToast("Pattern scan failed: " + err.message);
      setBusy(false, "Error");
    }
  });

  askForm.addEventListener("submit", (evt) => {
    evt.preventDefault();
    askQuestion(questionInput.value);
  });

  document.querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      askQuestion(btn.getAttribute("data-question") || "");
    });
  });

  document.getElementById("close-inspector-btn").addEventListener("click", () => {
    clearNode(inspectorBody);
    inspectorBody.appendChild(el("p", "muted-sm", "Select any source or click a citation pill inside an answer."));
  });

  document.getElementById("signout-btn").addEventListener("click", async () => {
    if (refreshToken && accessToken) {
      await apiFetch("/v1/auth/revoke", {
        method: "POST",
        body: JSON.stringify({ refresh_token: refreshToken }),
      }).catch(() => {});
    }
    accessToken = "";
    refreshToken = "";
    displayName = "";
    clearNode(sourcesList);
    clearNode(inspectorBody);
    toastBar.classList.add("hidden");
    workspaceView.classList.add("hidden");
    signinView.classList.remove("hidden");
  });
})();
