# PrivacyGuard AI — Hackathon Presentation Deck (11 Slides)

> **Format:** Ready for direct slide import (Marp / Slidev / Google Slides / PowerPoint). Each `---` marks a slide boundary, with presenter cues included.

---

## Slide 1 — PrivacyGuard AI
### Your device's local privacy firewall.

- **Problem Statement:** PS-09 — *On-Device PII & Credential Redactor for Browser Agents*
- **Core Thesis:** Prevent sensitive personal data, credentials, facial imagery, and confidential project identifiers from leaving the user's Windows device—**before** network transmission and **without** cloud inspection.
- **Stack:** Python 3.11 · PySide6 · Chrome Manifest V3 · SQLite + Windows DPAPI · Local spaCy NER · RapidOCR ONNX · OpenCV YuNet

*Presenter Note:* Emphasize that every model and validator runs 100% offline on local CPU—PrivacyGuard never sends sensitive data to an external API to check if it is sensitive.

---

## Slide 2 — The Real Exposure Problem

Modern users and AI browser agents leak confidential data across four everyday surfaces:

1. **Autonomous Browser Agents:** Scrape full DOM text and capture viewport screenshots (containing faces, PAN/Aadhaar cards, internal dashboards, and API keys) to send to remote LLMs.
2. **Document Uploads & Dropzones:** Users upload unredacted KYC PDFs, CSV payouts, DOCX memos, and screenshots to web portals.
3. **Clipboard & Cloud Chat Prompts:** Developers and analysts copy-paste live tokens (`sk-proj-...`, `AKIA...`), passwords, and customer records into web prompts.
4. **Forgotten Risky Downloads:** Sensitive statements accumulate unencrypted in `Downloads`.

**Gap in Existing Tools:** Cloud DLP requires shipping raw secrets off-device; simple regex scripts miss faces, scanned PDFs, and user-specific confidential project codes.

---

## Slide 3 — Five-Layer Local Protection Architecture

```mermaid
flowchart LR
    A["1. File & Download Guard\nWatchdog + Encrypted Vault"] --> E["Unified Local Engine\nRegex + Checksums + NER\nRapidOCR + YuNet Face CV"]
    B["2. Clipboard Guard\nWin32 Monitor + MV3 Paste"] --> E
    C["3. Upload & Dropzone Shield\nMV3 Input & Drop Capture"] --> E
    D["4. Browser-Agent Gateway\nPS-09 Multimodal Firewall"] --> E
    F["5. Teach PrivacyGuard\nDPAPI-Encrypted User Rules"] --> E
    E --> G["Sanitized Payload Only\n+ Zero-Secret Audit Log"]
```

- **Single Local Truth:** One modular engine powers desktop folder quarantine, clipboard alerts, browser upload/paste interception, and pre-transmission agent sanitization.
- **Zero Fabricated Metrics:** All 12 PySide6 screens reflect live SQLite state (starting at `0` on clean boot).

---

## Slide 4 — Multimodal Detection & Redaction Engine

- **Deterministic & Mathematical Checksums:**
  - **Aadhaar:** 12-digit format + **Verhoeff** dihedral group $D_5$ checksum validation.
  - **Payment Cards:** 13–19 digits + **Luhn** mod-10 validation (rejects invalid-checksum look-alikes).
  - **PAN & GSTIN:** ITD entity-character check + GST state code & **Mod-36** check character.
  - **Secrets:** OpenAI, Anthropic, AWS, GCP, GitHub, Slack, JWT, PEM Private Keys, DB URIs, and Shannon-entropy password assignments.
  - *Note: Mathematical checksums verify structural digit integrity only—never document authenticity.*
- **Local NLP (NER):** `spaCy en_core_web_sm` + Indian name/address context booster with coreference placeholders (`[PERSON_1]`, `[LOCATION_1]`).
- **Local Computer Vision:** `RapidOCR` (ONNX Runtime) maps character spans to tight pixel boxes + `OpenCV YuNet` neural face detector -> **pixel mosaic + Gaussian blur** (resists deblurring).

---

## Slide 5 — End-to-End Pre-Transmission Data Flow

```mermaid
sequenceDiagram
    participant Agent as Browser / Agent
    participant Ext as MV3 Hook / Local Bridge (127.0.0.1:18765)
    participant Eng as Local Engine (NER + OCR + YuNet)
    participant Dest as Destination Server (127.0.0.1:18766)

    Agent->>Ext: Outgoing Text / File / Screenshot
    Ext->>Ext: Hold Action Synchronously · Verify Token & Origin
    Ext->>Eng: Inspect Within Hard Timeout Guard (Fail-Closed)
    Eng-->>Ext: Risk Score + Sanitized Text + Blurred PNG/PDF
    Ext->>Dest: Release ONLY Sanitized Payload (or Cancel)
    Dest-->>Agent: Verbatim Wire Receipt Proves Raw Secrets Absent
```

- **Deep PDF Redaction:** Strips PDF `Info` & XMP metadata, applies `PyMuPDF` text-stream redaction, and blurs embedded XObject images even on hybrid text+image pages.

---

## Slide 6 — Security Engineering & Adversarial Hardening

We audited PrivacyGuard AI as an attacker trying to break it—and hardened every critical boundary:

- **Encrypted Quarantine Vault:** Files encrypted at rest with **AES-256-GCM** (`PGVAULT1` + nonce + SHA-256 AAD); 256-bit key sealed via **Windows DPAPI (`CryptProtectData`)** + `icacls` user-only ACLs. Bit-flip tampering raises `InvalidTag`.
- **Hardened Local Bridge (`127.0.0.1:18765`):**
  - Constant-time `X-PrivacyGuard-Token` verification.
  - Strict `Origin` allowlist (`chrome-extension://<id>`, `127.0.0.1:18766`) — **no wildcard CORS**.
  - Streaming chunked-body size limit (`413`), SSRF target lock, filename path-traversal stripping, and `504` fail-closed scanner timeouts.
- **Dropzone Bypass Mitigation:** Synchronous capture-phase `drop` listener intercepts `DataTransfer.files` before page JS executes.
- **Forensic Log Safety:** Raw secrets are scrubbed from audit logs and DPAPI-encrypted in rule tables (verified via binary scan of `.sqlite3` and `-wal` files).

---

## Slide 7 — Personal Sensitivity Learning (*Teach PrivacyGuard*)

Users define privacy differently—a project codename or family member's name is just as sensitive as a PAN.

1. **Method 1 — Custom Text / Identifier:** Protect names, project codes (`PRJ-TITAN-9042`), or internal phrases with configurable category, severity, and masking style.
2. **Method 2 — Interactive Document/Image Region Marking:** Drag a rectangle over a sensitive stamp or label in a screenshot/PDF; local OCR extracts reusable text patterns.
3. **Method 3 — Safe Pattern / Regex Sandbox:** Exact, case-insensitive, whole-word, partial, or ReDoS-checked regex rules with an inline live tester.

*Technical Honesty:* Rules personalize scanning immediately via DPAPI-encrypted SQLite storage across restarts—we distinguish deterministic pattern persistence from neural LLM weight retraining.

---

## Slide 8 — Empirical Detection Benchmarks (Honest Evaluation)

Evaluated with NER disabled to measure deterministic recognizer/validator accuracy without exaggeration:

| Benchmark Suite | Confusion Matrix | Precision | Recall | F1 | Key Findings |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **26-Sample Adversarial Audit Corpus** | `TP=14, FP=0, TN=10, FN=2` | **1.000** | **0.875** | **0.933** | `0` FPs on invalid Luhn/Verhoeff look-alikes; `2` FNs on `A B C D E 1 2 3 4 F` & verbal passphrase |
| **100-Sample Expanded Corpus (Overall)** | `TP=57, FP=1, TN=34, FN=8` | **0.983** | **0.877** | **0.927** | Tested across 65 positives + 35 hard negatives |
| ↳ *Standard Indian PII (28)* | `28 / 28 TP` | — | **100.0%** | — | Aadhaar, PAN, GSTIN, Mobile, UPI, Passport, `.co.in` |
| ↳ *Cards & Credentials (22)* | `21 / 22 TP` | — | **95.5%** | — | 1 FN on whitespace-padded quoted key |
| ↳ *Noisy & Obfuscated (15)* | `8 / 15 TP` | — | **53.3%** | — | Caught OCR/JSON/context noise; missed zero-width, Base64, & char-split evasion |
| ↳ *Hard Negatives (35)* | `34 / 35 TN` | — | **97.1% Spec.** | — | 1 FP where a 12-digit UUID tail satisfied Verhoeff by chance |

---

## Slide 9 — Honest Scope: Implemented vs. Partial vs. Unsupported

| Tier | Windows Workflows & Applications |
| :--- | :--- |
| **Genuinely Enforced** | • Automatic folder download quarantine (`TXT, CSV, PDF, DOCX, PNG, JPG`)<br>• Chrome/Edge HTTP(S) `<input type="file">`, DOM Drag-and-Drop (`drop`), and editable `paste` interception<br>• PS-09 Browser-Agent text + screenshot OCR/face-blur gateway<br>• Consent-gated AES-256-GCM Quarantine Vault & persistent Custom Rules |
| **Partially Implemented** | • **Global Windows Clipboard:** Detects sensitive copies system-wide and scrubs in 1 click, **but does not block `Ctrl+V`** in native Win32/UWP apps (Notepad, Slack Desktop, Terminal)<br>• **Visual Region Teaching:** Extracts OCR text from marked boxes (not arbitrary textless object matching) |
| **Unsupported (Future Scope)** | • Native desktop app network traffic (Outlook, desktop messengers, CLI `curl` — requires kernel WFP/minifilter)<br>• `chrome://` internal pages, non-DOM `showOpenFilePicker()`, `.zip`/`.xlsx`/`.exe` binaries, and Base64/character-split obfuscation |

---

## Slide 10 — Live Six-Step Demonstration Walkthrough

All steps run live offline from a clean start (`.\.venv\Scripts\python.exe main.py`) against `http://127.0.0.1:18766`:

1. **Download Quarantine:** Drop synthetic KYC record into monitored folder -> auto-encrypted into `.pgvault`.
2. **Controlled Release:** Export `*_sanitized.txt` while keeping encrypted original in vault; prove raw release requires explicit consent.
3. **Upload & Dropzone Shield:** Drag-and-drop sensitive file onto `127.0.0.1:18766` -> select **Redact** -> verify verbatim server receipt contains `[PAN_REDACTED]` and zero raw secrets.
4. **Protected Paste:** Copy synthetic API key + PAN -> desktop alert fires -> `Ctrl+V` in browser intercepts and pastes redacted text.
5. **Browser-Agent Firewall (PS-09):** Intercept agent text + KYC portrait screenshot -> show blurred face + blurred OCR fields received by `/demo/receive-agent`.
6. **Teach PrivacyGuard:** Teach `PRJ-TITAN-9042` -> restart app -> verify immediate detection & masking.

---

## Slide 11 — Verification Summary & Takeaways

- **24 / 24 Automated Tests Passing (`pytest -v -s` in 26s):**
  - Checksum & false-positive unit tests
  - Multi-format parsing & AES-256-GCM tamper detection (`InvalidTag`)
  - Binary forensic verification of `.sqlite3` & `-wal` files on disk
  - Hybrid PDF metadata + embedded image redaction & pixel-diff verification
  - Live TCP localhost bridge auth, origin lock, chunked `413` cap, & `504` fail-closed timeouts
  - Clean cold-restart persistence & compiled MV3 `dist/` verification
- **Key Takeaway:** PrivacyGuard AI proves that **practical, multimodal browser-agent and endpoint privacy protection can live entirely on the user's device**—fast, transparent, verifiable on the wire, and honest about its boundaries.
