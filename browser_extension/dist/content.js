"use strict";
(() => {
    const approvedFiles = new WeakSet();
    function sendBgMessage(msg) {
        return new Promise((resolve) => {
            chrome.runtime.sendMessage(msg, (resp) => {
                if (chrome.runtime.lastError) {
                    resolve({
                        blocked: true,
                        scanner_failed: true,
                        bridge_unreachable: true,
                        error: chrome.runtime.lastError.message || "Extension worker error",
                    });
                    return;
                }
                resolve(resp || { blocked: true, scanner_failed: true, error: "Empty response" });
            });
        });
    }
    function logDecision(payload) {
        chrome.runtime.sendMessage({ type: "PG_LOG_DECISION", payload });
    }
    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        const chunkSize = 0x8000;
        const chunks = [];
        for (let i = 0; i < bytes.length; i += chunkSize) {
            const sub = bytes.subarray(i, i + chunkSize);
            chunks.push(String.fromCharCode.apply(null, Array.from(sub)));
        }
        return btoa(chunks.join(""));
    }
    function base64ToUint8Array(b64) {
        const binary = atob(b64);
        const out = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            out[i] = binary.charCodeAt(i);
        }
        return out;
    }
    function resolveElementTarget(evTarget) {
        if (evTarget instanceof HTMLElement)
            return evTarget;
        if (evTarget instanceof Text && evTarget.parentElement)
            return evTarget.parentElement;
        if (document.activeElement instanceof HTMLElement)
            return document.activeElement;
        return null;
    }
    function isEditableTarget(el) {
        const resolved = resolveElementTarget(el);
        if (!resolved)
            return false;
        if (resolved instanceof HTMLTextAreaElement)
            return !resolved.readOnly && !resolved.disabled;
        if (resolved instanceof HTMLInputElement) {
            const t = (resolved.type || "text").toLowerCase();
            const textLike = ["text", "search", "email", "url", "tel", "password"].includes(t);
            return textLike && !resolved.readOnly && !resolved.disabled;
        }
        return resolved.isContentEditable;
    }
    function insertTextAtTarget(target, value) {
        target.focus();
        if (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) {
            const start = target.selectionStart ?? target.value.length;
            const end = target.selectionEnd ?? target.value.length;
            const before = target.value.slice(0, start);
            const after = target.value.slice(end);
            const valueSetter = target instanceof HTMLTextAreaElement
                ? Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set
                : Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
            if (valueSetter) {
                valueSetter.call(target, before + value + after);
            }
            else {
                target.value = before + value + after;
            }
            const caret = start + value.length;
            target.setSelectionRange(caret, caret);
            target.dispatchEvent(new InputEvent("input", {
                bubbles: true,
                inputType: "insertFromPaste",
                data: value,
            }));
            target.dispatchEvent(new Event("change", { bubbles: true }));
            return;
        }
        if (target.isContentEditable) {
            const inserted = document.execCommand("insertText", false, value);
            if (!inserted) {
                const dt = new DataTransfer();
                dt.setData("text/plain", value);
                target.dispatchEvent(new ClipboardEvent("paste", {
                    bubbles: true,
                    cancelable: true,
                    composed: true,
                    clipboardData: dt,
                }));
            }
        }
    }
    function showToast(message, tone = "ok") {
        const host = document.createElement("div");
        host.style.cssText = "position:fixed;bottom:20px;right:20px;z-index:2147483647;";
        const shadow = host.attachShadow({ mode: "closed" });
        const accent = tone === "ok" ? "#22c55e" : tone === "warn" ? "#eab308" : "#ef4444";
        shadow.innerHTML = `
      <div style="background:#0d1016;color:#f3f5f8;border:1px solid #232a36;border-left:3px solid ${accent};
                  padding:10px 14px;border-radius:6px;font:500 12.5px -apple-system,'Segoe UI',system-ui,sans-serif;
                  box-shadow:0 12px 32px rgba(0,0,0,0.65);max-width:380px;letter-spacing:-0.01em;">
        <span style="color:#8b95a5;font-weight:600;margin-right:6px;">PRIVACYGUARD</span>${escapeHtml(message)}
      </div>
    `;
        document.documentElement.appendChild(host);
        setTimeout(() => host.remove(), 4200);
    }
    function escapeHtml(raw) {
        return raw.replace(/[&<>"']/g, (ch) => {
            const map = {
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;",
            };
            return map[ch] || ch;
        });
    }
    function showProtectionModal(opts) {
        return new Promise((resolve) => {
            const host = document.createElement("div");
            host.style.cssText = "position:fixed;inset:0;z-index:2147483647;";
            const shadow = host.attachShadow({ mode: "closed" });
            const catPills = opts.categories
                .map((c) => `<span style="background:#161b24;border:1px solid #283140;color:#d0d7e2;padding:3px 8px;border-radius:4px;font:600 11px 'Cascadia Mono',Consolas,monospace;">${escapeHtml(c)}</span>`)
                .join(" ");
            shadow.innerHTML = `
        <div style="position:fixed;inset:0;background:rgba(5,7,11,0.82);backdrop-filter:blur(2px);display:flex;align-items:center;justify-content:center;font-family:-apple-system,'Segoe UI',system-ui,sans-serif;">
          <div style="background:#0e1218;color:#edf0f5;border:1px solid #242c3a;border-radius:8px;width:540px;max-width:92vw;padding:24px;box-shadow:0 28px 64px rgba(0,0,0,0.75);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
              <div style="font-size:15px;font-weight:600;color:#f8fafc;letter-spacing:-0.01em;">${escapeHtml(opts.title)}</div>
              <span style="background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.4);color:#f87171;padding:3px 9px;border-radius:4px;font:600 11px 'Cascadia Mono',Consolas,monospace;">
                RISK ${opts.riskScore}/100 · ${escapeHtml(opts.severity)}
              </span>
            </div>
            <p style="margin:0 0 14px;font-size:13px;color:#949eae;line-height:1.5;">${escapeHtml(opts.subtitle)}</p>
            <div style="margin-bottom:14px;display:flex;flex-wrap:wrap;gap:6px;">${catPills}</div>
            ${opts.sanitizedImageB64
                ? `<div style="margin-bottom:14px;">
                     <div style="font-size:10.5px;font-weight:600;letter-spacing:0.06em;color:#6e7a8a;margin-bottom:5px;">ON-DEVICE BLURRED IMAGE PREVIEW</div>
                     <div style="background:#080a0e;border:1px solid #1d2430;border-radius:6px;padding:8px;text-align:center;">
                       <img src="data:${escapeHtml(opts.sanitizedImageMime || "image/png")};base64,${opts.sanitizedImageB64}"
                            style="max-width:100%;max-height:170px;border-radius:4px;object-fit:contain;" alt="Sanitized preview" />
                     </div>
                   </div>`
                : ""}
            ${opts.sanitizedPreview
                ? `<div style="margin-bottom:14px;">
                     <div style="font-size:10.5px;font-weight:600;letter-spacing:0.06em;color:#6e7a8a;margin-bottom:5px;">ON-DEVICE SANITIZED PREVIEW</div>
                     <pre style="margin:0;max-height:110px;overflow:auto;background:#080a0e;border:1px solid #1d2430;border-radius:6px;padding:10px;font:11.5px 'Cascadia Mono',Consolas,monospace;white-space:pre-wrap;color:#cbd5e1;">${escapeHtml(opts.sanitizedPreview.slice(0, 600))}</pre>
                   </div>`
                : ""}
            <label style="display:flex;align-items:flex-start;gap:8px;font-size:12px;color:#949eae;margin-bottom:18px;cursor:pointer;line-height:1.4;">
              <input type="checkbox" id="pgConsentChk" style="margin-top:2px;" />
              <span>Authorize unredacted override: I understand the original content will be transmitted to this site.</span>
            </label>
            <div style="display:flex;gap:8px;justify-content:flex-end;border-top:1px solid #1b222e;padding-top:14px;">
              <button id="pgCancelBtn" style="background:#161b24;color:#d8dee9;border:1px solid #283140;border-radius:6px;padding:8px 14px;font-size:12.5px;font-weight:600;cursor:pointer;">Cancel</button>
              ${opts.canRedact
                ? `<button id="pgRedactBtn" style="background:#2563eb;color:#ffffff;border:1px solid #3b82f6;border-radius:6px;padding:8px 15px;font-size:12.5px;font-weight:600;cursor:pointer;">${escapeHtml(opts.redactLabel)}</button>`
                : ""}
              <button id="pgOverrideBtn" disabled style="background:#2a1215;color:#fca5a5;border:1px solid #7f1d1d;border-radius:6px;padding:8px 13px;font-size:12.5px;font-weight:600;opacity:0.4;cursor:not-allowed;">${escapeHtml(opts.overrideLabel)}</button>
            </div>
          </div>
        </div>
      `;
            document.documentElement.appendChild(host);
            const chk = shadow.getElementById("pgConsentChk");
            const overrideBtn = shadow.getElementById("pgOverrideBtn");
            const cancelBtn = shadow.getElementById("pgCancelBtn");
            const redactBtn = shadow.getElementById("pgRedactBtn");
            chk.addEventListener("change", () => {
                overrideBtn.disabled = !chk.checked;
                overrideBtn.style.opacity = chk.checked ? "1" : "0.4";
                overrideBtn.style.cursor = chk.checked ? "pointer" : "not-allowed";
            });
            const finish = (choice) => {
                host.remove();
                resolve(choice);
            };
            cancelBtn.addEventListener("click", () => finish({ action: "cancel" }));
            if (redactBtn) {
                redactBtn.addEventListener("click", () => finish({ action: "redact" }));
            }
            overrideBtn.addEventListener("click", () => {
                if (chk.checked)
                    finish({ action: "override" });
            });
        });
    }
    /**
     * Shared pre-upload file inspection workflow used by BOTH <input type="file">
     * and DOM drag-and-drop (`drop` with DataTransfer.files).
     */
    async function inspectAndResolveUploadFile(selectedFile, mechanismLabel, preReadBuffer) {
        if (approvedFiles.has(selectedFile)) {
            return selectedFile;
        }
        const buf = preReadBuffer ?? (await selectedFile.arrayBuffer());
        const contentB64 = arrayBufferToBase64(buf);
        const res = await sendBgMessage({
            type: "PG_SCAN_FILE",
            filename: selectedFile.name,
            contentB64,
            pageOrigin: window.location.origin,
        });
        if (res.scanner_failed) {
            // Fail-closed: never allow original file on scanner error or timeout
            showToast(res.error || `Scanner failed on '${selectedFile.name}'. Upload blocked.`, "danger");
            return null;
        }
        if (res.supported === false) {
            showToast(res.warning || `Format of '${selectedFile.name}' is unsupported for local scanning.`, "warn");
            approvedFiles.add(selectedFile);
            return selectedFile;
        }
        const isImg = /\.(png|jpe?g)$/i.test(selectedFile.name) || selectedFile.type.startsWith("image/");
        if (!res.has_sensitive_data) {
            if (isImg) {
                const decision = await showProtectionModal({
                    title: "Image Scan Completed",
                    subtitle: `No sensitive content was detected in '${selectedFile.name}', but automated image scans can miss details. The original will only be released if you explicitly authorize it.`,
                    categories: ["NO MATCHES DETECTED"],
                    riskScore: 0,
                    severity: "UNVERIFIED",
                    sanitizedPreview: "",
                    canRedact: false,
                    redactLabel: "Redact Image",
                    overrideLabel: "Upload Original Image",
                });
                const action = decision.action === "override"
                    ? "UPLOAD_CLEAN_IMAGE_OVERRIDE"
                    : "UPLOAD_CLEAN_IMAGE_CANCELLED";
                logDecision({
                    workflow: "browser_upload",
                    source_ref: `${selectedFile.name} (${window.location.origin})`,
                    detected_categories: [],
                    detection_count: 0,
                    severity: "UNVERIFIED",
                    risk_score: 0,
                    action_taken: action,
                    redaction_applied: false,
                    user_override: decision.action === "override",
                });
                if (decision.action !== "override") {
                    showToast(`Image upload of '${selectedFile.name}' cancelled.`, "warn");
                    return null;
                }
                approvedFiles.add(selectedFile);
                showToast(`Original image '${selectedFile.name}' released by explicit approval.`, "warn");
                return selectedFile;
            }
            approvedFiles.add(selectedFile);
            showToast(`'${selectedFile.name}' verified clean locally.`, "ok");
            return selectedFile;
        }
        const cats = res.detected_categories || ["SENSITIVE_CONTENT"];
        const riskScore = res.risk?.score ?? 65;
        const severity = res.risk?.severity ?? "HIGH";
        const decision = await showProtectionModal({
            title: `Sensitive ${mechanismLabel} Intercepted`,
            subtitle: `'${selectedFile.name}' contains ${res.total_detections || cats.length} sensitive item(s). Choose how to proceed before releasing to ${window.location.hostname}.`,
            categories: cats,
            riskScore,
            severity,
            sanitizedPreview: res.sanitized_text || "",
            sanitizedImageB64: isImg ? res.sanitized_file_b64 : undefined,
            sanitizedImageMime: selectedFile.type || "image/png",
            canRedact: Boolean(res.sanitized_file_b64),
            redactLabel: isImg ? "Blur Sensitive Regions & Paste/Upload" : "Redact & Use Sanitized Copy",
            overrideLabel: "Release Original",
        });
        if (decision.action === "cancel") {
            logDecision({
                workflow: "browser_upload",
                source_ref: `${selectedFile.name} (${window.location.origin})`,
                detected_categories: cats,
                detection_count: res.total_detections || 1,
                severity,
                risk_score: riskScore,
                action_taken: "UPLOAD_CANCELLED",
                redaction_applied: false,
                user_override: false,
            });
            showToast(`Upload of '${selectedFile.name}' cancelled.`, "warn");
            return null;
        }
        if (decision.action === "redact" && res.sanitized_file_b64) {
            const cleanBytes = base64ToUint8Array(res.sanitized_file_b64);
            const cleanName = res.sanitized_filename || `sanitized_${selectedFile.name}`;
            const sanitizedFile = new File([cleanBytes.buffer], cleanName, {
                type: selectedFile.type || "application/octet-stream",
            });
            approvedFiles.add(sanitizedFile);
            logDecision({
                workflow: "browser_upload",
                source_ref: `${selectedFile.name} (${window.location.origin})`,
                detected_categories: cats,
                detection_count: res.total_detections || 1,
                severity,
                risk_score: riskScore,
                action_taken: "UPLOAD_REDACTED",
                redaction_applied: true,
                user_override: false,
            });
            showToast(`Substituted sanitized copy '${cleanName}'.`, "ok");
            return sanitizedFile;
        }
        if (decision.action === "override") {
            approvedFiles.add(selectedFile);
            logDecision({
                workflow: "browser_upload",
                source_ref: `${selectedFile.name} (${window.location.origin})`,
                detected_categories: cats,
                detection_count: res.total_detections || 1,
                severity,
                risk_score: riskScore,
                action_taken: "UPLOAD_ORIGINAL_OVERRIDE",
                redaction_applied: false,
                user_override: true,
            });
            showToast(`Original file '${selectedFile.name}' released via explicit override.`, "warn");
            return selectedFile;
        }
        return null;
    }
    function imageFileFromDataUri(uri) {
        const match = uri.match(/^data:(image\/(?:png|jpeg|webp|gif|bmp));(base64,)?([\s\S]*)$/i);
        if (!match || match[3].length > 20_000_000)
            return null;
        try {
            const binary = match[2]
                ? atob(match[3])
                : decodeURIComponent(match[3]);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return new File([bytes], "clipboard_image", { type: match[1].toLowerCase() });
        }
        catch {
            return null;
        }
    }
    function extractPastedImageFiles(cd) {
        if (!cd)
            return { files: [], hasUnscannableImage: false };
        const found = new Set();
        let hasUnscannableImage = false;
        if (cd.items && cd.items.length > 0) {
            for (let i = 0; i < cd.items.length; i++) {
                const it = cd.items[i];
                if (it.kind === "file" && it.type.startsWith("image/")) {
                    const f = it.getAsFile();
                    if (f)
                        found.add(f);
                }
            }
        }
        if (cd.files && cd.files.length > 0) {
            for (let i = 0; i < cd.files.length; i++) {
                const f = cd.files[i];
                if (f.type.startsWith("image/") || /\.(png|jpe?g)$/i.test(f.name)) {
                    found.add(f);
                }
            }
        }
        const html = cd.getData("text/html");
        if (html) {
            const clipboardDoc = new DOMParser().parseFromString(html, "text/html");
            for (const image of Array.from(clipboardDoc.images)) {
                const src = image.getAttribute("src") || "";
                const file = src.toLowerCase().startsWith("data:image/")
                    ? imageFileFromDataUri(src)
                    : null;
                if (file) {
                    found.add(file);
                }
                else {
                    hasUnscannableImage = true;
                }
            }
        }
        const hasImageType = Array.from(cd.types || []).some((type) => type.toLowerCase().startsWith("image/"));
        if (hasImageType && found.size === 0) {
            hasUnscannableImage = true;
        }
        return { files: Array.from(found), hasUnscannableImage };
    }
    async function normalizeClipboardImageFile(rawFile) {
        const bitmap = await createImageBitmap(rawFile);
        try {
            const canvas = document.createElement("canvas");
            canvas.width = bitmap.width;
            canvas.height = bitmap.height;
            const context = canvas.getContext("2d");
            if (!context)
                throw new Error("Unable to initialize local image conversion.");
            context.drawImage(bitmap, 0, 0);
            const png = await new Promise((resolve, reject) => {
                canvas.toBlob((blob) => {
                    if (blob)
                        resolve(blob);
                    else
                        reject(new Error("Unable to convert clipboard image for local scanning."));
                }, "image/png");
            });
            return new File([png], "clipboard_screenshot.png", { type: "image/png" });
        }
        finally {
            bitmap.close();
        }
    }
    // ---------------------------------------------------------------------------
    // 1. Supported Paste Interception (Both Screenshot Images & Plain Text!)
    // ---------------------------------------------------------------------------
    document.addEventListener("paste", (event) => {
        // A. Check for pasted screenshot / image files FIRST (works on any DOM target: ChatGPT, WhatsApp Web, Gmail, etc.)
        const pastedImages = extractPastedImageFiles(event.clipboardData);
        if (pastedImages.files.length > 0 || pastedImages.hasUnscannableImage) {
            if (!pastedImages.hasUnscannableImage &&
                pastedImages.files.every((f) => approvedFiles.has(f))) {
                return;
            }
            // Hold screenshot paste synchronously before page scripts can read clipboardData
            event.preventDefault();
            event.stopImmediatePropagation();
            const pasteTarget = (event.target instanceof Node ? event.target : document.activeElement || document.body);
            void (async () => {
                try {
                    if (pastedImages.hasUnscannableImage) {
                        showToast("Image paste blocked: the clipboard image could not be read for local scanning.", "danger");
                        return;
                    }
                    showToast("Scanning pasted screenshot locally (OCR + Face Detection)...", "ok");
                    const staged = await Promise.all(pastedImages.files.map(async (f) => {
                        const file = await normalizeClipboardImageFile(f);
                        const buf = await file.arrayBuffer();
                        return { file, buf };
                    }));
                    const dt = new DataTransfer();
                    const resolvedList = [];
                    for (const item of staged) {
                        const resolved = await inspectAndResolveUploadFile(item.file, "Screenshot Paste", item.buf);
                        if (resolved) {
                            dt.items.add(resolved);
                            resolvedList.push(resolved);
                        }
                    }
                    if (resolvedList.length === 0) {
                        return;
                    }
                    const syntheticPaste = new ClipboardEvent("paste", {
                        bubbles: true,
                        cancelable: true,
                        composed: true,
                        clipboardData: dt,
                    });
                    const notCancelledByPageJs = pasteTarget.dispatchEvent(syntheticPaste);
                    // Fallback for plain rich-text [contenteditable] editors that rely on browser default image insertion
                    if (notCancelledByPageJs &&
                        pasteTarget instanceof HTMLElement &&
                        pasteTarget.isContentEditable) {
                        for (const rf of resolvedList) {
                            const rBuf = await rf.arrayBuffer();
                            const b64 = arrayBufferToBase64(rBuf);
                            const imgEl = document.createElement("img");
                            imgEl.src = `data:${rf.type || "image/png"};base64,${b64}`;
                            imgEl.style.maxWidth = "100%";
                            const sel = window.getSelection();
                            if (sel && sel.rangeCount > 0) {
                                const range = sel.getRangeAt(0);
                                range.deleteContents();
                                range.insertNode(imgEl);
                                range.collapse(false);
                            }
                            else {
                                pasteTarget.appendChild(imgEl);
                            }
                        }
                    }
                }
                catch (err) {
                    showToast(`Screenshot scan error — paste blocked (${String(err)}).`, "danger");
                }
            })();
            return;
        }
        // B. Plain-text paste interception on editable inputs (including #text nodes inside contenteditable)
        const target = resolveElementTarget(event.target);
        if (!target || !isEditableTarget(target))
            return;
        const text = event.clipboardData?.getData("text/plain") || "";
        if (!text.trim())
            return;
        event.preventDefault();
        event.stopImmediatePropagation();
        void (async () => {
            const res = await sendBgMessage({
                type: "PG_SCAN_TEXT",
                text,
                workflow: "browser_paste",
                pageOrigin: window.location.origin,
            });
            if (res.scanner_failed) {
                showToast(res.error || "Local scanner unavailable — paste held for safety.", "danger");
                return;
            }
            if (!res.has_sensitive_data) {
                insertTextAtTarget(target, text);
                return;
            }
            const cats = res.detected_categories || ["SENSITIVE_TEXT"];
            const riskScore = res.risk?.score ?? 50;
            const severity = res.risk?.severity ?? "HIGH";
            const decision = await showProtectionModal({
                title: "Sensitive Clipboard Paste Intercepted",
                subtitle: `Detected ${res.total_detections || cats.length} sensitive item(s) before pasting into ${window.location.hostname}.`,
                categories: cats,
                riskScore,
                severity,
                sanitizedPreview: res.sanitized_text || "",
                canRedact: Boolean(res.sanitized_text),
                redactLabel: "Paste Redacted Text",
                overrideLabel: "Paste Original",
            });
            if (decision.action === "cancel") {
                logDecision({
                    workflow: "browser_paste",
                    source_ref: window.location.origin,
                    detected_categories: cats,
                    detection_count: res.total_detections || 1,
                    severity,
                    risk_score: riskScore,
                    action_taken: "PASTE_CANCELLED",
                    redaction_applied: false,
                    user_override: false,
                });
                showToast("Sensitive paste cancelled.", "warn");
            }
            else if (decision.action === "redact") {
                insertTextAtTarget(target, res.sanitized_text || "");
                logDecision({
                    workflow: "browser_paste",
                    source_ref: window.location.origin,
                    detected_categories: cats,
                    detection_count: res.total_detections || 1,
                    severity,
                    risk_score: riskScore,
                    action_taken: "PASTE_REDACTED",
                    redaction_applied: true,
                    user_override: false,
                });
                showToast("Pasted locally sanitized text.", "ok");
            }
            else if (decision.action === "override") {
                insertTextAtTarget(target, text);
                logDecision({
                    workflow: "browser_paste",
                    source_ref: window.location.origin,
                    detected_categories: cats,
                    detection_count: res.total_detections || 1,
                    severity,
                    risk_score: riskScore,
                    action_taken: "PASTE_ORIGINAL_OVERRIDE",
                    redaction_applied: false,
                    user_override: true,
                });
                showToast("Original text pasted with explicit override.", "warn");
            }
        })();
    }, true);
    // ---------------------------------------------------------------------------
    // 2. Supported <input type="file"> Selection Interception (Single & Multiple)
    // ---------------------------------------------------------------------------
    document.addEventListener("change", (event) => {
        const input = event.target;
        if (!(input instanceof HTMLInputElement) || input.type !== "file")
            return;
        if (!input.files || input.files.length === 0)
            return;
        const incomingFiles = Array.from(input.files);
        if (incomingFiles.every((f) => approvedFiles.has(f)))
            return;
        // Block page upload scripts from seeing the uninspected change event
        event.stopImmediatePropagation();
        input.dataset.pgScanning = "true";
        void (async () => {
            try {
                // Read bytes into memory BEFORE clearing input.value so Chromium never revokes the File handle
                const staged = await Promise.all(incomingFiles.map(async (f) => ({ file: f, buf: await f.arrayBuffer() })));
                input.value = "";
                const dt = new DataTransfer();
                for (const item of staged) {
                    const resolved = await inspectAndResolveUploadFile(item.file, "File Upload", item.buf);
                    if (resolved) {
                        dt.items.add(resolved);
                    }
                }
                if (dt.files.length > 0) {
                    input.files = dt.files;
                    input.dispatchEvent(new Event("change", { bubbles: true }));
                }
                else {
                    input.value = "";
                }
            }
            catch (err) {
                input.value = "";
                showToast(`Unable to read selected file (${String(err)}).`, "danger");
            }
            finally {
                delete input.dataset.pgScanning;
            }
        })();
    }, true);
    // ---------------------------------------------------------------------------
    // 3. DOM Drag-and-Drop File Upload Interception (Mitigates Dropzone Bypass)
    // ---------------------------------------------------------------------------
    document.addEventListener("drop", (event) => {
        const droppedFiles = event.dataTransfer?.files
            ? Array.from(event.dataTransfer.files)
            : [];
        if (droppedFiles.length === 0)
            return;
        if (droppedFiles.every((f) => approvedFiles.has(f)))
            return;
        // Intercept synchronously in capture phase BEFORE any page dropzone handler reads DataTransfer.files
        event.preventDefault();
        event.stopImmediatePropagation();
        const dropTarget = (event.target instanceof Element ? event.target : document.body);
        // Start reading dropped File bytes synchronously before Chromium clears event.dataTransfer
        const stagedPromises = droppedFiles.map(async (f) => ({
            file: f,
            buf: await f.arrayBuffer(),
        }));
        void (async () => {
            try {
                const staged = await Promise.all(stagedPromises);
                const dt = new DataTransfer();
                for (const item of staged) {
                    const resolved = await inspectAndResolveUploadFile(item.file, "Drag-and-Drop Upload", item.buf);
                    if (resolved) {
                        dt.items.add(resolved);
                    }
                }
                if (dt.files.length === 0) {
                    return;
                }
                if (dropTarget instanceof HTMLInputElement && dropTarget.type === "file") {
                    dropTarget.files = dt.files;
                    dropTarget.dispatchEvent(new Event("change", { bubbles: true }));
                    return;
                }
                const syntheticDrop = new DragEvent("drop", {
                    bubbles: true,
                    cancelable: true,
                    composed: true,
                    dataTransfer: dt,
                });
                dropTarget.dispatchEvent(syntheticDrop);
            }
            catch (err) {
                showToast(`Drop scan failed (${String(err)}). Upload blocked.`, "danger");
            }
        })();
    }, true);
    // Prevent premature form submission while a file input is actively scanning
    document.addEventListener("submit", (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement))
            return;
        const busyInputs = form.querySelectorAll('input[type="file"][data-pg-scanning="true"]');
        if (busyInputs.length > 0) {
            event.preventDefault();
            event.stopPropagation();
            showToast("Wait for PrivacyGuard local file inspection to complete before submitting.", "warn");
        }
    }, true);
})();
