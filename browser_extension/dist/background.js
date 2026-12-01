"use strict";
(() => {
    const DEFAULT_BRIDGE_URL = "http://127.0.0.1:18765";
    const EXT_VERSION = "1.0.0";
    async function readBootstrapToken() {
        try {
            const bootUrl = chrome.runtime.getURL("dist/bridge_bootstrap.json");
            const resp = await fetch(bootUrl, { cache: "no-store" });
            if (resp.ok) {
                const bootData = await resp.json();
                if (bootData && typeof bootData.bridgeToken === "string" && bootData.bridgeToken.trim()) {
                    return {
                        bridgeUrl: typeof bootData.bridgeUrl === "string" ? bootData.bridgeUrl : undefined,
                        bridgeToken: bootData.bridgeToken.trim(),
                    };
                }
            }
        }
        catch (_err) {
            // Optional fallback to chrome.storage.local
        }
        return {};
    }
    async function loadStoredConfig() {
        const stored = await new Promise((resolve) => {
            chrome.storage.local.get({
                bridgeUrl: DEFAULT_BRIDGE_URL,
                bridgeToken: "",
                pasteEnabled: true,
                uploadEnabled: true,
            }, (items) => resolve(items));
        });
        // Always prefer the fresh desktop-synced bootstrap token when present so stale cached tokens never cause 401s
        const boot = await readBootstrapToken();
        const token = boot.bridgeToken || String(stored.bridgeToken || "").trim();
        if (boot.bridgeToken && boot.bridgeToken !== stored.bridgeToken) {
            chrome.storage.local.set({ bridgeToken: boot.bridgeToken });
        }
        return {
            bridgeUrl: boot.bridgeUrl || String(stored.bridgeUrl || DEFAULT_BRIDGE_URL),
            bridgeToken: token,
            pasteEnabled: Boolean(stored.pasteEnabled),
            uploadEnabled: Boolean(stored.uploadEnabled),
        };
    }
    async function sendHeartbeat() {
        const cfg = await loadStoredConfig();
        if (!cfg.bridgeToken) {
            return { ok: false, error: "Missing bridge token. Start PrivacyGuard Desktop to pair." };
        }
        try {
            const resp = await fetch(`${cfg.bridgeUrl}/api/v1/heartbeat`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-PrivacyGuard-Token": cfg.bridgeToken,
                },
                signal: AbortSignal.timeout(5000),
                body: JSON.stringify({ extension_version: EXT_VERSION }),
            });
            if (!resp.ok) {
                return { ok: false, error: `Bridge HTTP ${resp.status}` };
            }
            return await resp.json();
        }
        catch (err) {
            return { ok: false, bridge_unreachable: true, error: String(err) };
        }
    }
    chrome.runtime.onInstalled.addListener(() => {
        chrome.alarms.create("pgHeartbeat", { periodInMinutes: 0.5 });
        void sendHeartbeat();
    });
    chrome.alarms.onAlarm.addListener((alarm) => {
        if (alarm.name === "pgHeartbeat") {
            void sendHeartbeat();
        }
    });
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
        (async () => {
            const cfg = await loadStoredConfig();
            if (message.type === "PG_GET_STATUS") {
                const hb = await sendHeartbeat();
                sendResponse({
                    ...hb,
                    config: {
                        pasteEnabled: cfg.pasteEnabled,
                        uploadEnabled: cfg.uploadEnabled,
                        hasToken: Boolean(cfg.bridgeToken),
                    },
                });
                return;
            }
            if (message.type === "PG_SCAN_TEXT") {
                if (!cfg.pasteEnabled) {
                    sendResponse({ blocked: false, has_sensitive_data: false, disabled: true });
                    return;
                }
                if (!cfg.bridgeToken) {
                    sendResponse({
                        blocked: true,
                        scanner_failed: true,
                        bridge_unreachable: true,
                        error: "PrivacyGuard Extension is not paired with a local bridge token.",
                    });
                    return;
                }
                try {
                    const resp = await fetch(`${cfg.bridgeUrl}/api/v1/scan/text`, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-PrivacyGuard-Token": cfg.bridgeToken,
                        },
                        signal: AbortSignal.timeout(15000),
                        body: JSON.stringify({
                            text: message.text,
                            workflow: message.workflow || "browser_paste",
                            page_origin: message.pageOrigin || "browser_tab",
                        }),
                    });
                    const data = await resp.json().catch(() => ({}));
                    if (!resp.ok) {
                        sendResponse({
                            blocked: true,
                            scanner_failed: true,
                            error: data.error || data.detail || `Local bridge error (HTTP ${resp.status})`,
                        });
                        return;
                    }
                    sendResponse(data);
                }
                catch (err) {
                    sendResponse({
                        blocked: true,
                        scanner_failed: true,
                        bridge_unreachable: true,
                        error: `Local PrivacyGuard Desktop bridge is unreachable: ${String(err)}`,
                    });
                }
                return;
            }
            if (message.type === "PG_SCAN_FILE") {
                if (!cfg.uploadEnabled) {
                    sendResponse({ blocked: false, has_sensitive_data: false, supported: true, disabled: true });
                    return;
                }
                if (!cfg.bridgeToken) {
                    sendResponse({
                        blocked: true,
                        scanner_failed: true,
                        bridge_unreachable: true,
                        error: "PrivacyGuard Extension is not paired with a local bridge token.",
                    });
                    return;
                }
                try {
                    const resp = await fetch(`${cfg.bridgeUrl}/api/v1/scan/file`, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-PrivacyGuard-Token": cfg.bridgeToken,
                        },
                        signal: AbortSignal.timeout(25000),
                        body: JSON.stringify({
                            filename: message.filename,
                            content_b64: message.contentB64,
                            workflow: "browser_upload",
                            page_origin: message.pageOrigin || "browser_tab",
                            generate_sanitized: true,
                        }),
                    });
                    const data = await resp.json().catch(() => ({}));
                    if (!resp.ok) {
                        sendResponse({
                            blocked: true,
                            scanner_failed: true,
                            error: data.error || data.detail || `Local bridge error (HTTP ${resp.status})`,
                        });
                        return;
                    }
                    sendResponse(data);
                }
                catch (err) {
                    sendResponse({
                        blocked: true,
                        scanner_failed: true,
                        bridge_unreachable: true,
                        error: `Local PrivacyGuard Desktop bridge is unreachable: ${String(err)}`,
                    });
                }
                return;
            }
            if (message.type === "PG_LOG_DECISION") {
                if (!cfg.bridgeToken) {
                    sendResponse({ ok: false });
                    return;
                }
                try {
                    await fetch(`${cfg.bridgeUrl}/api/v1/decision/log`, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-PrivacyGuard-Token": cfg.bridgeToken,
                        },
                        body: JSON.stringify(message.payload),
                    });
                    sendResponse({ ok: true });
                }
                catch (_err) {
                    sendResponse({ ok: false });
                }
                return;
            }
            sendResponse({ ok: false, error: "Unknown message type" });
        })();
        return true;
    });
})();
