# PrivacyGuard AI

**Your device's local privacy firewall.**

> **Hackathon Problem Statement — PS-09:** *On-Device PII & Credential Redactor for Browser Agents*, engineered into a practical, local-first, multimodal privacy firewall for Windows.

PrivacyGuard AI inspects, controls, and redacts sensitive personal identifiers, financial records, credentials, facial imagery, and user-defined confidential information **100% locally on-device** before accidental exposure through file downloads, clipboard operations, browser uploads, and autonomous browser agents.

---

## 1. Installation & Quick Start (Windows 10/11)

### Prerequisites
- Windows 10 or Windows 11 (64-bit)
- Python 3.11+
- Google Chrome or Microsoft Edge (for loading the unpacked Manifest V3 extension)
- *Optional:* Node.js 18+ (only required if modifying TypeScript sources in `browser_extension/src/`; precompiled JavaScript is ready in `browser_extension/dist/`).

### Step 1 — Virtual Environment & Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```
All required models and libraries (`Presidio Analyzer`, spaCy `en_core_web_sm` v3.8.0, `RapidOCR` ONNX CPU models, and `privacyguard/models_local/face_detection_yunet_2023mar.onnx`) are installed locally. After setup, PrivacyGuard AI runs **100% offline** with zero cloud API calls.

### Step 2 — Launch Desktop Application & Local Services
```powershell
.\.venv\Scripts\python.exe main.py
```
On startup, `main.py` initializes:
1. **PySide6 Windows Desktop Console** (12 operational screens; SQLite telemetry starts cleanly at `0` on a fresh installation).
2. **Authenticated Local Security Bridge** bound strictly to `http://127.0.0.1:18765`.
3. **Destination Payload Verification Lab** bound to `http://127.0.0.1:18766` (visibly displays verbatim server-received text, bytes, SHA-256 hashes, and images).
4. **Watchdog Folder Monitor** and **Windows Clipboard Protection Monitor**.

### Step 3 — Load the Unpacked Chrome / Edge Extension
1. Navigate to `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `browser_extension` folder (which loads `manifest.json` and compiled scripts from `browser_extension/dist/`).
4. `main.py` automatically provisions `browser_extension/dist/bridge_bootstrap.json` with your local `X-PrivacyGuard-Token` on startup so the extension authenticates out-of-the-box.

---

## 2. Architecture & Pre-Transmission Data Flow

### System Architecture Diagram

```mermaid
flowchart TD
    subgraph Win["PrivacyGuard AI Windows Host (100% On-Device)"]
        UI["PySide6 Desktop Console\n12 Operational Screens + Background QThreads"]
        FW["Folder Protection (Watchdog)\nWrite-Stability + Mtime/SHA-256 Dedup"]
        CM["Clipboard Monitor (Win32)\nCF_UNICODETEXT Inspection + 1-Click Scrub"]
        ENG["Multimodal Detection & Redaction Engine\nRegex • Verhoeff/Luhn/GSTIN • Presidio + spaCy NER\nRapidOCR ONNX • OpenCV YuNet Face CV • Custom Rules"]
        VAULT["Encrypted Quarantine Vault\nAES-256-GCM + Windows DPAPI Master Key + ACLs"]
        DB[("SQLite WAL Database\nDPAPI-Encrypted Rules • Zero-Secret Audit Logs")]
        BR["Local Security Bridge (127.0.0.1:18765)\nToken Auth • Origin Allowlist • Streaming Limit • 504 Timeout"]
    end

    subgraph Web["Browser & Autonomous Agent Workflows"]
        EXT["Chrome Manifest V3 Extension (dist/)\nInput Change • Dropzone Drop • Paste Capture"]
        AGENT["Browser-Agent Client (PS-09)\nExtracted DOM Text + Viewport Screenshot"]
        DEST["Destination Verification Server (127.0.0.1:18766)\nDisplays Verbatim Received Wire Payloads"]
    end

    UI <--> DB
    FW --> ENG
    CM --> ENG
    ENG --> VAULT
    ENG --> DB
    EXT <-->|"127.0.0.1 + X-PrivacyGuard-Token"| BR
    AGENT -->|"Raw Multimodal Context (Local Only)"| BR
    BR <--> ENG
    EXT -->|"Sanitized File/Text or Explicit Consent"| DEST
    BR -->|"Sanitized Text + Blurred Screenshot Only"| DEST
```

### Pre-Transmission Multimodal Data-Flow Diagram

```mermaid
sequenceDiagram
    autonumber
    participant User as User / Browser Agent
    participant Hook as MV3 Extension / Agent Hook
    participant Bridge as Local Bridge (127.0.0.1:18765)
    participant Engine as Local NER + Checksum + OCR + YuNet
    participant DB as SQLite Audit Log (Scrubbed)
    participant Server as Destination Server (127.0.0.1:18766)

    User->>Hook: Select/Drop File, Paste Text, or Prepare Agent Payload
    Hook->>Hook: Hold DOM Action Synchronously (preventDefault / clear input)
    Hook->>Bridge: POST /api/v1/scan/* or /agent/intercept (X-PrivacyGuard-Token)
    Bridge->>Bridge: Verify Token, Origin, Streaming Size (<=15MB), Timeout Guard
    Bridge->>Engine: Run Regex + Checksums + Presidio/spaCy NER + RapidOCR + YuNet Face CV
    alt Scanner Error or Timeout
        Engine-->>Bridge: Exception / Timeout (504 / 500)
        Bridge->>DB: Log Fail-Closed Block (Zero Raw Secrets)
        Bridge-->>Hook: { blocked: true, scanner_failed: true }
        Hook-->>User: Block Transmission (Never Silently Upload Original)
    else Sensitive Data Detected
        Engine-->>Bridge: Risk Score + Categories + Sanitized Copy / Blurred PNG
        Bridge->>DB: Log Interception Metadata (Raw Values Scrubbed)
        Bridge-->>Hook: Return Sanitized Payload + Risk Breakdown
        User->>Hook: Choose Redact (or Cancel / Explicit Consent Override)
        Hook->>Server: Transmit ONLY Sanitized Payload
        Server-->>User: Display Verbatim Received Sanitized Payload
    end
```

---

## 3. Security Design & Adversarial Hardening

- **Localhost-Only Authenticated Bridge ([server.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/bridge/server.py)):** Bound exclusively to `127.0.0.1:18765`. Enforces constant-time `secrets.compare_digest` on `X-PrivacyGuard-Token`, strict `Origin` allowlisting (`chrome-extension://<32-char-id>` and `127.0.0.1:18766` — zero wildcard `*` CORS), streaming `receive()` byte caps (`413` on both `Content-Length` and chunked bodies), path-traversal filename stripping, SSRF target restrictions, and `asyncio.wait_for` fail-closed `504` timeouts.
- **DPAPI + AES-256-GCM Quarantine Vault ([dpapi.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/security/dpapi.py), [quarantine.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/protection/quarantine.py)):** Quarantined files are encrypted with 256-bit AES-GCM (`PGVAULT1` header + 96-bit nonce + SHA-256 AAD). Ciphertext tampering raises `InvalidTag`. The 256-bit master key is sealed on disk via Windows `CryptProtectData` (DPAPI) and restricted to the current Windows user via `icacls`.
- **Deep PDF & Image Sanitization ([parsers.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/protection/parsers.py), [vision_engine.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/detection/vision_engine.py)):** PDF sanitization wipes document metadata (`doc.set_metadata({})`) and XMP XML packets, applies true stream redactions (`page.apply_redactions`), AND scans/blurs embedded XObject images even on hybrid text+image pages. Image sanitization applies pixelation mosaic + heavy Gaussian blur across mapped OCR spans and YuNet face regions so glyphs resist deblurring.
- **DOM Input + Dropzone Interception ([content.ts](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/browser_extension/src/content.ts)):** Captures `paste`, `<input type="file">` `change` (single & multiple), and `drop` (`DataTransfer.files`) events in the capture phase before page scripts execute.
- **Zero Cleartext Secrets on Disk ([db.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/database/db.py), [sanitizer_check.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/security/sanitizer_check.py)):** User-taught custom patterns are stored AES-GCM/DPAPI encrypted in SQLite, and `scrub_sensitive_substrings` strips detected values before every `audit_logs` insert (verified via binary forensics on `privacyguard.sqlite3` and `-wal` files).

---

## 4. Repeatable Six-Step Live Demonstration

Synthetic test files (containing **zero** real personal data) are located in `demo_samples/` and can be regenerated anytime from the Dashboard (**Generate Synthetic Demo Pack**).

1. **Step 1 — Download Protection:** Launch `.\.venv\Scripts\python.exe main.py`. On **Dashboard**, click **Simulate Sensitive Download (Demo 1)** (or click **Download Synthetic KYC Fixture** on `http://127.0.0.1:18766`). PrivacyGuard detects the Verhoeff-valid synthetic Aadhaar, PAN (`ABCDE1234F`), email, and phone number, scores risk, moves the file into the encrypted **Quarantine Vault**, and logs the event without raw values.
2. **Step 2 — Controlled Quarantine Release:** Open **Quarantine**, select the quarantined file, inspect its safe redacted preview, and click **Create & Release Sanitized Copy**. Open the exported `*_sanitized.txt` file to confirm all sensitive tokens are masked while the original stays encrypted in the vault. Verify **Release Original** requires explicit confirmation.
3. **Step 3 — Browser Upload & Dropzone Protection:** Click **Browser Protection -> Open Controlled Demo & Payload Verification Portal (`http://127.0.0.1:18766`)**. Select or drag-and-drop `demo_samples/demo1_synthetic_kyc_record.txt` (or `demo3_synthetic_cloud_handover.pdf`). In the PrivacyGuard modal, click **Redact & Use Sanitized Copy**, then click **Transmit File to Destination Server**. Confirm in the right-hand **Actual Server-Received Payloads** panel that `ABCDE1234F` and the synthetic Aadhaar are absent on the server.
4. **Step 4 — Clipboard & Paste Protection:** Open **Clipboard Protection** in the desktop app and click **Copy Synthetic Sensitive Snippet (Test Demo 4)** to trigger the local clipboard alert. Switch to `http://127.0.0.1:18766` (*Demo 4*) and press `Ctrl+V` in the prompt box—choose **Paste Redacted Text** and submit to verify the sanitized prompt on the server.
5. **Step 5 — Browser-Agent Multimodal Firewall (PS-09):** In **Browser-Agent Firewall** (or *Demo 5* on `http://127.0.0.1:18766`), load the synthetic KYC agent context + face screenshot and click **Intercept, Redact & Transmit Sanitized**. Inspect `[PERSON_1]`, `[PAN_REDACTED]`, `[AADHAAR_REDACTED]`, `[EMAIL_REDACTED]`, and `[API_KEY_REDACTED]`, plus the blurred portrait face and OCR regions delivered to `/demo/receive-agent`.
6. **Step 6 — Teach PrivacyGuard & Clean Restart Persistence:** Scan `demo_samples/demo6_project_titan_roadmap.txt` in **File Scanner** (initially clean). Open **Teach PrivacyGuard**, click **Pre-Fill Demo 6 Example (`PRJ-TITAN-9042`)**, and save. Close and restart `main.py`, re-scan `demo6_project_titan_roadmap.txt`, and confirm `CUSTOM:PROJECT_CODE` is detected and masked (`[PROJECT_CODE_REDACTED]`).

---

## 5. Empirical Detection Benchmarks (Unexaggerated)

We evaluate structured/credential detection honestly on **two deterministic synthetic benchmarks** (NER disabled to measure deterministic recognizer/validator precision and recall without inflation):

### A. 26-Sample Adversarial Audit Benchmark ([test_adversarial_security_audit.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_adversarial_security_audit.py))
| Metric | Value | Notes |
| :--- | :--- | :--- |
| **Confusion Matrix** | `TP=14, FP=0, TN=10, FN=2` | 16 positive cases + 10 look-alike hard negatives |
| **Precision** | **1.000 (100.0%)** | Zero false positives across invalid-Verhoeff/Luhn/GSTIN look-alikes |
| **Recall** | **0.875 (87.5%)** | Missed 2 deliberate evasion cases: `A B C D E 1 2 3 4 F` and an unlabeled verbal passphrase |

### B. 100-Sample Expanded Indian PII, Credential & Obfuscation Benchmark ([benchmark.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/privacyguard/demo/benchmark.py))
| Cohort | Samples | TP / Positives (or TN / Negatives) | Cohort Rate | Analysis |
| :--- | :--- | :--- | :--- | :--- |
| **Standard Indian PII** (Aadhaar, PAN, GSTIN, Mobile, UPI, Passport, `.co.in` Email) | 28 | `28 / 28` TP | **100.0% Recall** | Checksum & contextual recognizers matched all standard formats |
| **Financial Cards & Credentials** (Luhn Cards, OpenAI/AWS/GCP/GitHub/Slack, JWT, PEM, DB URIs, Passwords) | 22 | `21 / 22` TP (`1 FN`) | **95.5% Recall** | Missed 1 whitespace-padded quoted value (`api_key: " pg_live_... "`) |
| **Noisy & Adversarial Obfuscations** (OCR typos, JSON/uppercase, spaced chars, zero-width space, Base64, `[at]`) | 15 | `8 / 15` TP (`7 FN`) | **53.3% Recall** | Caught noisy/contextual variants; missed deliberate character-splitting, zero-width injection, Base64, and verbal passphrases |
| **Hard Negatives** (Invalid Verhoeff/Luhn/GSTIN, Git SHAs, UUIDs, UI prompts, IP:ports) | 35 | `34 / 35` TN (`1 FP`) | **97.1% Specificity** | 1 FP where a 12-digit trailing UUID segment happened to satisfy Verhoeff (`446655440000`) |
| **Overall (100 Samples)** | **100** | **`TP=57, FP=1, TN=34, FN=8`** | **Precision: `0.983` · Recall: `0.877` · F1: `0.927`** | Reproducible via `.\.venv\Scripts\python.exe -m privacyguard.demo.benchmark` |

> **Checksum Disclaimer:** Mathematical checksum conformance (Verhoeff, Luhn, GSTIN Mod-36) validates structural digit integrity against typos only; it **never** proves that an identity card or financial instrument is genuine or belongs to a specific person.

---

## 6. Windows Workflow Coverage & Limitations Matrix

| Protection Status | Workflows & Applications Covered | Technical Explanation / Boundary |
| :--- | :--- | :--- |
| **Implemented & Enforced** | • Monitored folders (`Downloads`, custom folders) for `.txt`, `.csv`, `.pdf`, `.docx`, `.png`, `.jpg/.jpeg`<br>• Chrome/Edge HTTP(S) `<input type="file">`, DOM Drag-and-Drop (`drop`), and `<input>`/`<textarea>`/`contenteditable` paste via MV3 extension<br>• Browser-Agent payloads routed through `127.0.0.1:18765/api/v1/agent/intercept`<br>• DPAPI/AES-256-GCM Quarantine Vault & persistent Custom Sensitivity Rules | Pre-transmission blocking, redaction, and consent gates are verified end-to-end on disk and over localhost HTTP wire payloads. |
| **Partially Implemented** | • **System-wide Windows Clipboard (`clipboard_monitor.py`)**<br>• **Teach PrivacyGuard Method 2 (Image Region Marking)** | • Desktop clipboard monitor detects sensitive copies across Windows and offers 1-click scrubbing, **but cannot block `Ctrl+V`** inside native apps (Notepad, Word, Slack Desktop, Terminal).<br>• Image region marking extracts reusable OCR text patterns; it does not perform general invariant visual object matching on textless photos. |
| **Unsupported (Out of Scope)** | • Native desktop network uploads (Outlook, Teams/Slack/Discord desktop apps, FTP, CLI `curl`)<br>• Non-Chromium browsers without extension, `chrome://` / `edge://` internal pages, and Chromium `window.showOpenFilePicker()` direct File System Access API<br>• Archives, encrypted Office docs, & binaries (`.zip`, `.7z`, `.xlsx`, `.pptx`, `.exe`)<br>• Adversarial character-split, zero-width, or Base64-encoded secrets | Operating as an unprivileged user-mode application without kernel file-system minifilters or TLS MITM root certificates keeps the system safe, stable, and transparent. Same-user processes share Windows DPAPI user scope. |

---

## 7. Automated Test Verification (`27 passed`)

Run all functional, adversarial, clean-restart, extension-bundle, and benchmark tests:
```powershell
.\.venv\Scripts\pytest.exe -v -s
```
Latest verified execution: **`27 passed, 0 failed, 0 skipped in 36.71s`** across:
- [test_adversarial_security_audit.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_adversarial_security_audit.py) (7 adversarial & forensic tests)
- [test_expanded_indian_pii_benchmark.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_expanded_indian_pii_benchmark.py) (3 benchmark, clean-restart, & MV3 `dist/` tests)
- [test_bridge_upload_and_agent.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_bridge_upload_and_agent.py) (4 bridge, upload, OCR+face blur, & live TCP server tests)
- [test_clipboard_and_custom_rules.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_clipboard_and_custom_rules.py) (3 clipboard, rule persistence, & region OCR tests)
- [test_file_and_quarantine.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_file_and_quarantine.py) (2 multi-format parser, stability, & AES-GCM quarantine tests)
- [test_validators_and_detection.py](file:///c:/Users/steph/NEXT%20GEN%20HACKATHON/tests/test_validators_and_detection.py) (6 checksum, secret, Presidio, NER, & false-positive tests)

---

## 8. Public Static Showcase (Netlify)

The `site/` directory is a static, synthetic-data-only project showcase. It does not run the
scanner, accept uploads, or send requests to a backend. Deploy the repository to Netlify using
the included `netlify.toml`; its publish directory is `site/` and no build command is required.

The interactive scanner and destination-verification portal remain local-only and require the
Windows desktop app and localhost bridge described above. Do not treat the hosted showcase as
an online PII-scanning service.
