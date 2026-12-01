(() => {
  const badge = document.getElementById("bridgeBadge") as HTMLElement;
  const tabScope = document.getElementById("tabScopeStatus") as HTMLElement;
  const ocrStatus = document.getElementById("ocrStatus") as HTMLElement;
  const nerStatus = document.getElementById("nerStatus") as HTMLElement;
  const pasteToggle = document.getElementById("enablePasteToggle") as HTMLInputElement;
  const uploadToggle = document.getElementById("enableUploadToggle") as HTMLInputElement;
  const tokenInput = document.getElementById("tokenInput") as HTMLInputElement;
  const saveBtn = document.getElementById("saveTokenBtn") as HTMLButtonElement;
  const pingBtn = document.getElementById("pingBridgeBtn") as HTMLButtonElement;
  const statusMsg = document.getElementById("statusMsg") as HTMLElement;

  function inspectActiveTab(): void {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const url = tabs[0]?.url || "";
      if (url.startsWith("http://") || url.startsWith("https://")) {
        tabScope.textContent = "Protected (HTTP/HTTPS)";
        tabScope.style.color = "#34d399";
      } else {
        tabScope.textContent = "Unsupported Page";
        tabScope.style.color = "#f59e0b";
      }
    });
  }

  function refreshBridgeStatus(): void {
    chrome.runtime.sendMessage({ type: "PG_GET_STATUS" }, (resp) => {
      if (resp && resp.ok && resp.status) {
        badge.textContent = "Connected";
        badge.className = "pg-badge pg-badge-online";
        ocrStatus.textContent = resp.status.ocr_available ? "Active" : "Unavailable";
        nerStatus.textContent = resp.status.local_ner_available ? "Active" : "Unavailable";
        statusMsg.textContent = "Authenticated with local PrivacyGuard Desktop.";
      } else {
        badge.textContent = "Disconnected";
        badge.className = "pg-badge pg-badge-offline";
        ocrStatus.textContent = "—";
        nerStatus.textContent = "—";
        statusMsg.textContent = resp?.error || "Desktop bridge offline or token missing.";
      }
      if (resp?.config) {
        pasteToggle.checked = Boolean(resp.config.pasteEnabled);
        uploadToggle.checked = Boolean(resp.config.uploadEnabled);
      }
    });
  }

  chrome.storage.local.get({ bridgeToken: "" }, (items) => {
    if (items.bridgeToken) {
      tokenInput.value = String(items.bridgeToken);
    }
  });

  pasteToggle.addEventListener("change", () => {
    chrome.storage.local.set({ pasteEnabled: pasteToggle.checked });
  });

  uploadToggle.addEventListener("change", () => {
    chrome.storage.local.set({ uploadEnabled: uploadToggle.checked });
  });

  saveBtn.addEventListener("click", () => {
    const val = tokenInput.value.trim();
    chrome.storage.local.set({ bridgeToken: val }, () => {
      statusMsg.textContent = "Token saved. Verifying connection...";
      refreshBridgeStatus();
    });
  });

  pingBtn.addEventListener("click", () => {
    statusMsg.textContent = "Pinging 127.0.0.1:18765...";
    refreshBridgeStatus();
  });

  inspectActiveTab();
  refreshBridgeStatus();
})();
