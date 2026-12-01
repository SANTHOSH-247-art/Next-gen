"""Primary PySide6 screens: Dashboard, File Scanner, Quarantine, Clipboard, Browser, Agent Firewall."""

from __future__ import annotations

import base64
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import httpx
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import (
    generate_synthetic_agent_screenshot_png,
    make_synthetic_aadhaar,
)
from privacyguard.demo.seed_demo_files import generate_demo_sample_pack
from privacyguard.protection.clipboard_monitor import write_windows_clipboard_text
from privacyguard.ui.widgets import (
    HorizontalBreakdownChart,
    MetricTile,
    ScaledImagePreview,
    make_card,
    severity_badge_style,
    status_pill_style,
)
from privacyguard.ui.workers import TaskRunner


def _make_header(title: str, subtitle: str) -> QVBoxLayout:
    box = QVBoxLayout()
    box.setSpacing(3)
    t = QLabel(title)
    t.setObjectName("PageTitle")
    s = QLabel(subtitle)
    s.setObjectName("PageSubtitle")
    s.setWordWrap(True)
    box.addWidget(t)
    box.addWidget(s)
    return box


# =============================================================================
# 1. Dashboard Screen
# =============================================================================
class DashboardScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, runner: TaskRunner, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.runner = runner
        self.notify_refresh = notify_refresh
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)

        hdr_row = QHBoxLayout()
        hdr_row.addLayout(
            _make_header(
                "Security Operations Dashboard",
                "Live local telemetry from SQLite and active protection engines — zero cloud transmission.",
            )
        )
        hdr_row.addStretch()

        self.seed_btn = QPushButton("Generate Synthetic Demo Pack")
        self.seed_btn.clicked.connect(self._on_generate_demo_pack)
        self.sim_dl_btn = QPushButton("Simulate Sensitive Download (Demo 1)")
        self.sim_dl_btn.setObjectName("PrimaryButton")
        self.sim_dl_btn.clicked.connect(self._on_simulate_download)
        hdr_row.addWidget(self.seed_btn)
        hdr_row.addWidget(self.sim_dl_btn)
        root.addLayout(hdr_row)

        # 7 Metric tiles
        grid = QGridLayout()
        grid.setSpacing(10)
        self.tile_scanned = MetricTile("Files Scanned", "Monitored & manual", "#3b82f6")
        self.tile_quarantined = MetricTile("Quarantined", "Encrypted in vault", "#ef4444")
        self.tile_detected = MetricTile("Sensitive Detections", "Cumulative items", "#f59e0b")
        self.tile_uploads = MetricTile("Uploads Protected", "Redacted or cancelled", "#10b981")
        self.tile_clipboard = MetricTile("Clipboard Warnings", "Sensitive copies", "#8b5cf6")
        self.tile_agent = MetricTile("Agent Sanitized", "Pre-transmission", "#06b6d4")
        self.tile_rules = MetricTile("Custom Rules", "Teach PrivacyGuard", "#60a5fa")

        tiles = [
            self.tile_scanned,
            self.tile_quarantined,
            self.tile_detected,
            self.tile_uploads,
            self.tile_clipboard,
            self.tile_agent,
            self.tile_rules,
        ]
        for idx, tile in enumerate(tiles):
            grid.addWidget(tile, idx // 4, idx % 4)

        # Live Protection Summary Card in slot (1, 3)
        status_card = make_card()
        sc_layout = QVBoxLayout(status_card)
        sc_layout.setContentsMargins(14, 12, 14, 12)
        sc_title = QLabel("Live Firewall Posture")
        sc_title.setStyleSheet("font-size:12px; font-weight:700; color:#94a6c6;")
        self.posture_badge = QLabel("Checking...")
        self.posture_sub = QLabel("Local-only mode active")
        self.posture_sub.setStyleSheet("font-size:11px; color:#647696;")
        sc_layout.addWidget(sc_title)
        sc_layout.addWidget(self.posture_badge)
        sc_layout.addWidget(self.posture_sub)
        grid.addWidget(status_card, 1, 3)
        root.addLayout(grid)

        # Charts row
        charts_row = QHBoxLayout()
        charts_row.setSpacing(12)

        wf_card = make_card()
        wf_layout = QVBoxLayout(wf_card)
        wf_layout.setContentsMargins(14, 12, 14, 12)
        wf_lbl = QLabel("Events by Protection Workflow")
        wf_lbl.setObjectName("SectionHeader")
        self.wf_chart = HorizontalBreakdownChart("No workflow activity yet (counts start at 0).")
        wf_layout.addWidget(wf_lbl)
        wf_layout.addWidget(self.wf_chart)

        sev_card = make_card()
        sev_layout = QVBoxLayout(sev_card)
        sev_layout.setContentsMargins(14, 12, 14, 12)
        sev_lbl = QLabel("Detections by Risk Severity")
        sev_lbl.setObjectName("SectionHeader")
        self.sev_chart = HorizontalBreakdownChart("No sensitive findings recorded yet.")
        sev_layout.addWidget(sev_lbl)
        sev_layout.addWidget(self.sev_chart)

        charts_row.addWidget(wf_card, 1)
        charts_row.addWidget(sev_card, 1)
        root.addLayout(charts_row)

        # Recent Security Events Table
        recent_card = make_card()
        rc_layout = QVBoxLayout(recent_card)
        rc_layout.setContentsMargins(14, 12, 14, 12)
        rc_hdr = QHBoxLayout()
        rc_lbl = QLabel("Recent Security Events (Raw Values Never Stored)")
        rc_lbl.setObjectName("SectionHeader")
        self.empty_hint = QLabel("")
        self.empty_hint.setObjectName("MutedText")
        rc_hdr.addWidget(rc_lbl)
        rc_hdr.addStretch()
        rc_hdr.addWidget(self.empty_hint)
        rc_layout.addLayout(rc_hdr)

        self.recent_table = QTableWidget(0, 6)
        self.recent_table.setAlternatingRowColors(True)
        self.recent_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.recent_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.recent_table.setHorizontalHeaderLabels(
            ["Timestamp", "Event Type", "Workflow", "Source Reference", "Categories", "Action Taken"]
        )
        self.recent_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        rc_layout.addWidget(self.recent_table)
        root.addWidget(recent_card, 1)

    def refresh_data(self) -> None:
        m = self.core.db.get_dashboard_metrics()
        self.tile_scanned.set_value(m["files_scanned"])
        self.tile_quarantined.set_value(
            m["active_quarantined"], f"Total ever quarantined: {m['total_quarantined']}"
        )
        self.tile_detected.set_value(m["sensitive_items_detected"])
        self.tile_uploads.set_value(m["uploads_protected"])
        self.tile_clipboard.set_value(m["clipboard_warnings"])
        self.tile_agent.set_value(m["agent_payloads_sanitized"])
        self.tile_rules.set_value(
            m["custom_rules_enabled"], f"{m['custom_rules_total']} total rule(s)"
        )

        sys_st = self.core.get_system_protection_status()
        core_ok = (
            sys_st["desktop_engine"]
            and sys_st["file_monitoring_active"]
            and sys_st["browser_bridge_active"]
        )
        self.posture_badge.setText("ACTIVE & LOCAL" if core_ok else "PARTIAL PROTECTION")
        self.posture_badge.setStyleSheet(status_pill_style(core_ok, warn_if_false=True))
        ext_txt = "Ext Connected" if sys_st["browser_extension_connected"] else "Ext Unpaired/Idle"
        self.posture_sub.setText(
            f"OCR: {'Ready' if sys_st['ocr_available'] else 'Off'} • NER: {'Ready' if sys_st['local_ner_available'] else 'Off'} • {ext_txt}"
        )

        self.wf_chart.set_data(m["workflow_breakdown"])
        self.sev_chart.set_data(m["severity_breakdown"])

        logs = self.core.db.query_audit_logs(limit=12)
        self.recent_table.setRowCount(len(logs))
        self.empty_hint.setText("0 events recorded yet." if not logs else f"Showing latest {len(logs)} event(s)")
        for r_idx, row in enumerate(logs):
            cats = ", ".join(row["detected_categories_list"]) or "—"
            vals = [
                row["timestamp"].replace("T", " ")[:19],
                row["event_type"],
                row["workflow"],
                row["source_ref"],
                cats,
                row["action_taken"],
            ]
            for c_idx, val in enumerate(vals):
                self.recent_table.setItem(r_idx, c_idx, QTableWidgetItem(str(val)))

    def _on_generate_demo_pack(self) -> None:
        target = Path.cwd() / "demo_samples"
        self.seed_btn.setEnabled(False)

        def _work():
            return generate_demo_sample_pack(self.core, target)

        def _done(created: Dict[str, Path]):
            self.seed_btn.setEnabled(True)
            files_list = "\n".join(f"• {p.name}" for p in created.values())
            QMessageBox.information(
                self,
                "Synthetic Demo Pack Created",
                f"Generated {len(created)} synthetic test files in:\n{target}\n\n{files_list}\n\n"
                "No fake database counts were added.",
            )

        self.runner.run(_work, _done, lambda err: (self.seed_btn.setEnabled(True), QMessageBox.warning(self, "Error", err)))

    def _on_simulate_download(self) -> None:
        watched = self.core.watcher.watched_directories or self.core.config.monitored_folders
        if not watched:
            QMessageBox.warning(self, "No Monitored Folder", "Configure a monitored folder in Settings first.")
            return
        dest_dir = Path(watched[0])
        syn_aadhaar = make_synthetic_aadhaar("48291037462")
        sample_file = dest_dir / "downloaded_synthetic_kyc_demo1.txt"
        sample_file.write_text(
            "DOWNLOADED SYNTHETIC KYC RECORD (DEMO 1)\n"
            "========================================\n"
            "Customer Name: Rahul Sharma\n"
            f"Aadhaar Number: {syn_aadhaar}\n"
            "PAN Number: ABCDE1234F\n"
            "Email: rahul.sharma@example.com\n"
            "Mobile: +91 98765 43210\n",
            encoding="utf-8",
        )
        # Ensure watcher processes if OS notification is delayed
        self.runner.run(
            lambda: self.core.watcher.process_file_synchronously(sample_file),
            lambda _res: (
                self.notify_refresh(),
                QMessageBox.information(
                    self,
                    "Download Protection Triggered",
                    f"Dropped '{sample_file.name}' into monitored folder:\n{dest_dir}\n\n"
                    "PrivacyGuard scanned the file locally, classified its risk, and moved it into the encrypted Quarantine Vault.",
                ),
            ),
        )


# =============================================================================
# 2. File Scanner Screen
# =============================================================================
class FileScannerScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, runner: TaskRunner, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.runner = runner
        self.notify_refresh = notify_refresh
        self._last_file_path: Optional[Path] = None
        self._last_scan_result = None
        self._last_sanitized_bytes: Optional[bytes] = None
        self._last_sanitized_name: str = ""
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)
        root.addLayout(
            _make_header(
                "Local Multimodal File & Text Scanner",
                "Inspect TXT, CSV, PDF, DOCX, PNG, and JPG/JPEG files locally using regex, checksums, spaCy NER, RapidOCR, and YuNet face detection.",
            )
        )

        ctrl_card = make_card()
        ctrl = QHBoxLayout(ctrl_card)
        ctrl.setContentsMargins(14, 12, 14, 12)
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Select a file to inspect locally...")
        self.path_input.setReadOnly(True)
        browse_btn = QPushButton("Browse & Scan File...")
        browse_btn.setObjectName("PrimaryButton")
        browse_btn.clicked.connect(self._browse_and_scan)

        self.quarantine_btn = QPushButton("Move File to Quarantine")
        self.quarantine_btn.setObjectName("DangerButton")
        self.quarantine_btn.setEnabled(False)
        self.quarantine_btn.clicked.connect(self._quarantine_current_file)

        self.export_clean_btn = QPushButton("Save Sanitized Copy...")
        self.export_clean_btn.setObjectName("SuccessButton")
        self.export_clean_btn.setEnabled(False)
        self.export_clean_btn.clicked.connect(self._save_sanitized_copy)

        ctrl.addWidget(self.path_input, 1)
        ctrl.addWidget(browse_btn)
        ctrl.addWidget(self.export_clean_btn)
        ctrl.addWidget(self.quarantine_btn)
        root.addWidget(ctrl_card)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        # Risk banner
        risk_card = make_card()
        rl = QHBoxLayout(risk_card)
        rl.setContentsMargins(14, 10, 14, 10)
        self.risk_badge = QLabel("RISK: 0/100 (NONE)")
        self.risk_badge.setStyleSheet(severity_badge_style("NONE"))
        self.risk_summary_lbl = QLabel("Select a file or paste sample text below to run local analysis.")
        self.risk_summary_lbl.setWordWrap(True)
        rl.addWidget(self.risk_badge)
        rl.addWidget(self.risk_summary_lbl, 1)
        root.addWidget(risk_card)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Detections & Risk Factors
        left_card = make_card()
        ll = QVBoxLayout(left_card)
        ll.setContentsMargins(12, 12, 12, 12)
        ll.addWidget(QLabel("Detected Sensitive Entities & Checksum Status"))
        self.det_table = QTableWidget(0, 5)
        self.det_table.setAlternatingRowColors(True)
        self.det_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.det_table.setHorizontalHeaderLabels(
            ["Category", "Masked Hint", "Source", "Checksum/Rule", "Confidence"]
        )
        self.det_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ll.addWidget(self.det_table, 2)

        ll.addWidget(QLabel("Explainable Risk Score Breakdown"))
        self.factors_box = QPlainTextEdit()
        self.factors_box.setReadOnly(True)
        self.factors_box.setMaximumHeight(120)
        ll.addWidget(self.factors_box, 1)

        # Right: Sanitized Output Preview + Quick Ad-hoc Text Scanner
        right_card = make_card()
        rl_right = QVBoxLayout(right_card)
        rl_right.setContentsMargins(12, 12, 12, 12)
        hdr_inline = QHBoxLayout()
        hdr_inline.addWidget(QLabel("Sanitized Text / Blurred Image Preview"))
        hdr_inline.addStretch()
        scan_inline_btn = QPushButton("Scan Inline Text")
        scan_inline_btn.clicked.connect(self._scan_inline_text)
        hdr_inline.addWidget(scan_inline_btn)
        rl_right.addLayout(hdr_inline)

        self.sanitized_preview = QPlainTextEdit()
        self.sanitized_preview.setPlaceholderText(
            "Sanitized text preview appears here (or type/paste text here and click 'Scan Inline Text')..."
        )
        rl_right.addWidget(self.sanitized_preview, 1)

        self.img_preview = ScaledImagePreview("Sanitized image preview (for PNG/JPG scans)")
        self.img_preview.setVisible(False)
        rl_right.addWidget(self.img_preview, 1)

        splitter.addWidget(left_card)
        splitter.addWidget(right_card)
        splitter.setSizes([540, 540])
        root.addWidget(splitter, 1)

    def _browse_and_scan(self) -> None:
        file_str, _ = QFileDialog.getOpenFileName(
            self,
            "Select File to Scan Locally",
            str(Path.cwd()),
            "Supported Files (*.txt *.csv *.pdf *.png *.jpg *.jpeg *.docx);;All Files (*.*)",
        )
        if not file_str:
            return
        target = Path(file_str)
        self.path_input.setText(str(target))
        self.progress.setVisible(True)
        self.quarantine_btn.setEnabled(False)
        self.export_clean_btn.setEnabled(False)

        def _work():
            raw = target.read_bytes()
            if self.core.scanner.is_supported_extension(target.suffix):
                res, clean_bytes, clean_name = self.core.scanner.create_sanitized_bytes(
                    raw, filename=target.name, workflow="manual_scan"
                )
                return target, res, clean_bytes, clean_name
            else:
                res = self.core.scanner.scan_file(target, workflow="manual_scan")
                return target, res, None, ""

        def _done(payload):
            self.progress.setVisible(False)
            t_path, res, clean_bytes, clean_name = payload
            self._last_file_path = t_path
            self._last_scan_result = res
            self._last_sanitized_bytes = clean_bytes
            self._last_sanitized_name = clean_name

            forbidden = [m.raw_value for m in res.matches if m.raw_value]
            self.core.db.log_audit_event(
                event_type="FILE_SCANNED" if not res.error else "FILE_SCAN_UNSUPPORTED",
                workflow="manual_scan",
                source_ref=t_path.name,
                detected_categories=res.detected_categories,
                detection_count=len(res.matches) + res.faces_detected,
                severity=res.risk.severity.value,
                risk_score=res.risk.score,
                action_taken="SCANNED_MANUAL" if not res.error else "REJECTED_UNSUPPORTED",
                processing_result="SUCCESS" if not res.error else "UNSUPPORTED",
                forbidden_raw_values=forbidden,
            )
            self._render_scan_result(res, clean_bytes)
            self.notify_refresh()

        def _err(msg: str):
            self.progress.setVisible(False)
            QMessageBox.critical(self, "Scan Error", msg)

        self.runner.run(_work, _done, _err)

    def _scan_inline_text(self) -> None:
        raw_txt = self.sanitized_preview.toPlainText().strip()
        if not raw_txt:
            return
        res = self.core.engine.scan_text(
            raw_txt, source_type="text", source_ref="inline_editor", workflow="manual_scan"
        )
        self._last_file_path = None
        self._last_scan_result = res
        self._last_sanitized_bytes = (res.sanitized_text or "").encode("utf-8")
        self._last_sanitized_name = "inline_sanitized.txt"
        self._render_scan_result(res, None)
        self.notify_refresh()

    def _render_scan_result(self, res, clean_bytes: Optional[bytes]) -> None:
        if res.error:
            self.risk_badge.setText("UNSUPPORTED / ERROR")
            self.risk_badge.setStyleSheet(severity_badge_style("MEDIUM"))
            self.risk_summary_lbl.setText(res.error)
            self.det_table.setRowCount(0)
            self.factors_box.setPlainText(res.error)
            self.img_preview.setVisible(False)
            return

        sev = res.risk.severity.value
        self.risk_badge.setText(f"RISK: {res.risk.score}/100 ({sev})")
        self.risk_badge.setStyleSheet(severity_badge_style(sev))
        self.risk_summary_lbl.setText(res.risk.summary)

        rows = list(res.matches)
        total_rows = len(rows) + (1 if res.faces_detected > 0 else 0)
        self.det_table.setRowCount(total_rows)
        for idx, m in enumerate(rows):
            chk = (
                "Verified"
                if m.validator_passed is True
                else ("Failed/Context" if m.validator_passed is False else "Pattern/Model")
            )
            vals = [
                m.category,
                m.masked_hint(),
                m.detector_source,
                chk,
                f"{m.confidence:.2f}",
            ]
            for c_idx, v in enumerate(vals):
                self.det_table.setItem(idx, c_idx, QTableWidgetItem(v))

        if res.faces_detected > 0:
            r_i = len(rows)
            for c_idx, v in enumerate(["FACE", f"{res.faces_detected} face region(s)", "yunet_cv", "Neural CV", "0.88"]):
                self.det_table.setItem(r_i, c_idx, QTableWidgetItem(v))

        factor_lines = [f"+{f.points} pts — {f.factor}: {f.detail}" for f in res.risk.factors]
        factor_lines.append(
            "\nNote: Checksum validity verifies digit structure only and does not prove document authenticity."
        )
        self.factors_box.setPlainText("\n".join(factor_lines))

        self.sanitized_preview.setPlainText(res.sanitized_text or "")
        if res.file_type in ("png", "jpg", "jpeg") and clean_bytes:
            self.img_preview.setVisible(True)
            self.img_preview.set_image_bytes(clean_bytes)
        else:
            self.img_preview.setVisible(False)

        self.export_clean_btn.setEnabled(clean_bytes is not None)
        self.quarantine_btn.setEnabled(
            bool(self._last_file_path and self._last_file_path.exists() and res.has_sensitive_data)
        )

    def _quarantine_current_file(self) -> None:
        if not self._last_file_path or not self._last_scan_result:
            return
        ans = QMessageBox.question(
            self,
            "Move File to Encrypted Quarantine",
            f"Encrypt '{self._last_file_path.name}' into PrivacyGuard's DPAPI-protected Quarantine Vault "
            "and remove it from its current folder?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        item_id = self.core.quarantine.quarantine_file(
            self._last_file_path, self._last_scan_result, move_original=True, workflow="manual_scan"
        )
        self.quarantine_btn.setEnabled(False)
        self.notify_refresh()
        QMessageBox.information(
            self,
            "File Quarantined",
            f"Moved '{self._last_file_path.name}' into Quarantine Vault (Item #{item_id}).",
        )

    def _save_sanitized_copy(self) -> None:
        if not self._last_sanitized_bytes:
            return
        default_out = self.core.config.sanitized_output_dir / (
            self._last_sanitized_name or "sanitized_output.txt"
        )
        save_str, _ = QFileDialog.getSaveFileName(
            self, "Save Sanitized Copy", str(default_out)
        )
        if not save_str:
            return
        Path(save_str).write_bytes(self._last_sanitized_bytes)
        QMessageBox.information(
            self,
            "Sanitized Copy Saved",
            f"Saved redacted copy to:\n{save_str}\n\nOriginal file was kept untouched.",
        )


# =============================================================================
# 3. Quarantine Vault Screen
# =============================================================================
class QuarantineScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, runner: TaskRunner, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.runner = runner
        self.notify_refresh = notify_refresh
        self._selected_id: Optional[int] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.addLayout(
            _make_header(
                "Encrypted Quarantine Vault",
                "Quarantined files are encrypted at rest with AES-256-GCM (master key sealed via Windows DPAPI). Originals are never silently deleted.",
            )
        )
        hdr.addStretch()
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["ALL", "QUARANTINED", "RELEASED_ORIGINAL", "DELETED"])
        self.filter_combo.currentTextChanged.connect(lambda _t: self.refresh_data())
        hdr.addWidget(QLabel("Status:"))
        hdr.addWidget(self.filter_combo)
        root.addLayout(hdr)

        splitter = QSplitter(Qt.Orientation.Vertical)

        table_card = make_card()
        tl = QVBoxLayout(table_card)
        tl.setContentsMargins(12, 12, 12, 12)
        self.table = QTableWidget(0, 7)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Quarantined At", "Filename", "Risk", "Severity", "Categories", "Status"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._on_select_row)
        tl.addWidget(self.table)
        splitter.addWidget(table_card)

        detail_card = make_card()
        dl = QVBoxLayout(detail_card)
        dl.setContentsMargins(14, 12, 14, 12)

        self.meta_lbl = QLabel("Select a quarantined file above to inspect its safe preview and release controls.")
        self.meta_lbl.setWordWrap(True)
        self.meta_lbl.setStyleSheet("color:#93c5fd; font-weight:600;")
        dl.addWidget(self.meta_lbl)

        preview_row = QHBoxLayout()
        self.safe_text_preview = QPlainTextEdit()
        self.safe_text_preview.setReadOnly(True)
        self.safe_text_preview.setPlaceholderText("Safe redacted preview (raw secrets never shown here)...")
        self.safe_img_preview = ScaledImagePreview("Blurred image preview")
        self.safe_img_preview.setVisible(False)
        preview_row.addWidget(self.safe_text_preview, 3)
        preview_row.addWidget(self.safe_img_preview, 2)
        dl.addLayout(preview_row, 1)

        btn_row = QHBoxLayout()
        self.btn_sanitized = QPushButton("Create & Release Sanitized Copy")
        self.btn_sanitized.setObjectName("SuccessButton")
        self.btn_sanitized.clicked.connect(self._action_release_sanitized)

        self.btn_isolate = QPushButton("Isolate (Remove from Folder)")
        self.btn_isolate.clicked.connect(self._action_isolate_original)

        self.btn_keep = QPushButton("Keep Quarantined")
        self.btn_keep.clicked.connect(self._action_keep)

        self.btn_release_orig = QPushButton("Release Original (Consent)")
        self.btn_release_orig.clicked.connect(self._action_release_original)

        self.btn_delete = QPushButton("Delete Vault Entry")
        self.btn_delete.setObjectName("DangerButton")
        self.btn_delete.clicked.connect(self._action_delete)

        for b in (self.btn_sanitized, self.btn_isolate, self.btn_keep, self.btn_release_orig, self.btn_delete):
            b.setEnabled(False)
            btn_row.addWidget(b)
        dl.addLayout(btn_row)

        splitter.addWidget(detail_card)
        splitter.setSizes([280, 300])
        root.addWidget(splitter, 1)

    def refresh_data(self) -> None:
        items = self.core.db.list_quarantine_items(self.filter_combo.currentText())
        self.table.setRowCount(len(items))
        for r_idx, it in enumerate(items):
            cats = ", ".join(it["detected_categories_list"])
            vals = [
                str(it["id"]),
                it["quarantined_at"].replace("T", " ")[:19],
                it["original_filename"],
                f"{it['risk_score']}/100",
                it["severity"],
                cats,
                it["status"],
            ]
            for c_idx, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, int(it["id"]))
                self.table.setItem(r_idx, c_idx, cell)
        if not items:
            self._selected_id = None
            self._set_buttons_enabled(False)

    def _set_buttons_enabled(self, active_vault: bool, orig_exists: bool = False) -> None:
        self.btn_sanitized.setEnabled(active_vault)
        self.btn_isolate.setEnabled(active_vault and orig_exists)
        self.btn_keep.setEnabled(active_vault)
        self.btn_release_orig.setEnabled(active_vault)
        self.btn_delete.setEnabled(active_vault)

    def _on_select_row(self) -> None:
        sel = self.table.selectedItems()
        if not sel:
            self._selected_id = None
            self._set_buttons_enabled(False, False)
            return
        item_id = int(sel[0].data(Qt.ItemDataRole.UserRole))
        self._selected_id = item_id
        item = self.core.db.get_quarantine_item(item_id)
        if not item:
            return

        orig_present = Path(item["original_path"]).exists()
        loc_state = "Present in source folder (Upload Shield active)" if orig_present else "Isolated in Vault only"
        self.meta_lbl.setText(
            f"Item #{item['id']} · {loc_state} · Path: {item['original_path']} · "
            f"SHA-256: {item['sha256_hash'][:16]}..."
        )
        self.safe_text_preview.setPlainText(item["safe_preview_text"])

        in_vault = item["status"] == "QUARANTINED"
        self._set_buttons_enabled(in_vault, orig_present)

        if in_vault and item["file_type"].lower() in ("png", "jpg", "jpeg"):
            self.safe_img_preview.setVisible(True)
            img_bytes = self.core.quarantine.get_sanitized_image_preview_bytes(item_id)
            self.safe_img_preview.set_image_bytes(img_bytes)
        else:
            self.safe_img_preview.setVisible(False)

    def _action_release_sanitized(self) -> None:
        if self._selected_id is None:
            return
        iid = self._selected_id
        self.runner.run(
            lambda: self.core.quarantine.create_and_release_sanitized_copy(iid),
            lambda res: (
                self.refresh_data(),
                self.notify_refresh(),
                QMessageBox.information(
                    self,
                    "Sanitized Copy Created",
                    f"Created redacted copy at:\n{res[0]}\n\n"
                    "All detected sensitive values were masked. Original remains safely encrypted in Quarantine.",
                ),
            ),
            lambda err: QMessageBox.critical(self, "Error", err),
        )

    def _action_release_original(self) -> None:
        if self._selected_id is None:
            return
        ans = QMessageBox.warning(
            self,
            "Explicit Security Consent Required",
            "WARNING: Releasing the original file restores unredacted sensitive data to disk.\n\n"
            "Do you explicitly authorize releasing the unredacted original file?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            restored = self.core.quarantine.release_original(self._selected_id, user_confirmed=True)
            self.refresh_data()
            self.notify_refresh()
            QMessageBox.information(
                self,
                "Original Released",
                f"Released original file to:\n{restored}\n\n"
                "File has been allowlisted so Folder Protection will not re-quarantine it.",
            )
        except Exception as exc:
            QMessageBox.critical(self, "Release Failed", f"Could not release quarantined file:\n{exc}")

    def _action_isolate_original(self) -> None:
        if self._selected_id is None:
            return
        removed = self.core.quarantine.isolate_original_on_disk(self._selected_id)
        self.refresh_data()
        self.notify_refresh()
        if removed:
            QMessageBox.information(
                self,
                "Original Isolated",
                "Removed the unencrypted file from its source folder. Encrypted copy remains protected in Quarantine.",
            )

    def _action_keep(self) -> None:
        if self._selected_id is None:
            return
        self.core.quarantine.keep_quarantined(self._selected_id)
        self.refresh_data()
        self.notify_refresh()
        QMessageBox.information(self, "Quarantine Retained", "Recorded review decision: file remains quarantined.")

    def _action_delete(self) -> None:
        if self._selected_id is None:
            return
        ans = QMessageBox.warning(
            self,
            "Confirm Permanent Vault Deletion",
            "Shred and permanently delete this encrypted quarantined file?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self.core.quarantine.delete_quarantined_file(self._selected_id, user_confirmed=True)
        self.refresh_data()
        self.notify_refresh()


# =============================================================================
# 4. Clipboard Protection Screen
# =============================================================================
class ClipboardProtectionScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.notify_refresh = notify_refresh
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)
        root.addLayout(
            _make_header(
                "Local Clipboard Protection",
                "Inspects copied text locally in real time without interfering with nonsensitive clipboard operations.",
            )
        )

        status_card = make_card()
        sl = QVBoxLayout(status_card)
        sl.setContentsMargins(16, 14, 16, 14)

        top_row = QHBoxLayout()
        self.enable_chk = QCheckBox("Enable Real-Time Windows Clipboard Monitoring")
        self.enable_chk.setChecked(self.core.clipboard.status.enabled)
        self.enable_chk.toggled.connect(self._on_toggle)
        self.state_badge = QLabel("MONITORING")
        top_row.addWidget(self.enable_chk)
        top_row.addStretch()
        top_row.addWidget(self.state_badge)
        sl.addLayout(top_row)

        self.detail_lbl = QLabel("Clipboard clean — no sensitive patterns detected in current clipboard buffer.")
        self.detail_lbl.setWordWrap(True)
        sl.addWidget(self.detail_lbl)

        self.hints_box = QPlainTextEdit()
        self.hints_box.setReadOnly(True)
        self.hints_box.setMaximumHeight(105)
        self.hints_box.setPlaceholderText("Detected category hints appear here (raw values hidden)...")
        sl.addWidget(self.hints_box)

        self.clip_img_preview = ScaledImagePreview("Blurred preview of copied screenshot")
        self.clip_img_preview.setMaximumHeight(190)
        self.clip_img_preview.setVisible(False)
        sl.addWidget(self.clip_img_preview)

        btn_row = QHBoxLayout()
        self.sanitize_clip_btn = QPushButton("Sanitize System Clipboard Now (Replace with Redacted)")
        self.sanitize_clip_btn.setObjectName("SuccessButton")
        self.sanitize_clip_btn.clicked.connect(self._sanitize_now)

        demo_copy_btn = QPushButton("Copy Synthetic Sensitive Snippet (Test Demo 4)")
        demo_copy_btn.setObjectName("PrimaryButton")
        demo_copy_btn.clicked.connect(self._copy_synthetic_demo)

        btn_row.addWidget(self.sanitize_clip_btn)
        btn_row.addWidget(demo_copy_btn)
        btn_row.addStretch()
        sl.addLayout(btn_row)
        root.addWidget(status_card)

        scope_card = make_card()
        scl = QVBoxLayout(scope_card)
        scl.setContentsMargins(16, 14, 16, 14)
        scl_hdr = QLabel("Supported Paste Interception Scope & Windows OS Limitation")
        scl_hdr.setObjectName("SectionHeader")
        scl_txt = QLabel(
            "• Desktop Clipboard Monitor: Detects sensitive text copied anywhere on Windows, alerts you "
            "immediately, and lets you scrub the system clipboard in one click.\n"
            "• Pre-Paste Blocking & Redaction: Enforced inside supported HTTP/HTTPS browser pages via the "
            "PrivacyGuard Chrome Extension (Cancel, Paste Redacted, or Explicit Override).\n"
            "• Honest Technical Boundary: Standard user-mode Windows Python apps cannot safely hook and "
            "veto Ctrl+V inside arbitrary native Win32/UWP apps without invasive global keyboard hooks "
            "that break normal accessibility and input reliability."
        )
        scl_txt.setWordWrap(True)
        scl_txt.setObjectName("MutedText")
        scl.addWidget(scl_hdr)
        scl.addWidget(scl_txt)
        root.addWidget(scope_card)
        root.addStretch()

    def _on_toggle(self, checked: bool) -> None:
        self.core.clipboard.set_enabled(checked)
        self.refresh_data()

    def _sanitize_now(self) -> None:
        kind = self.core.clipboard.status.content_kind
        ok = self.core.clipboard.sanitize_active_clipboard()
        self.refresh_data()
        self.notify_refresh()
        if ok:
            msg = (
                "Replaced sensitive Windows clipboard screenshot with a blurred bitmap."
                if kind == "image"
                else "Replaced sensitive Windows clipboard text with placeholders."
            )
            QMessageBox.information(self, "Clipboard Sanitized", msg)

    def _copy_synthetic_demo(self) -> None:
        sample = (
            "Customer Rahul Sharma | PAN: ABCDE1234F | Email: rahul@example.com | "
            "API Key: sk-proj-SyntheticDemoSecretKey9876543210"
        )
        write_windows_clipboard_text(sample)
        self.core.clipboard.inspect_copied_text(sample, force=True)
        self.refresh_data()
        self.notify_refresh()

    def refresh_data(self) -> None:
        st = self.core.clipboard.status
        self.enable_chk.blockSignals(True)
        self.enable_chk.setChecked(st.enabled)
        self.enable_chk.blockSignals(False)

        if not st.enabled:
            self.state_badge.setText("PAUSED")
            self.state_badge.setStyleSheet(status_pill_style(False, warn_if_false=True))
            self.detail_lbl.setText("Clipboard monitoring is currently disabled.")
            self.sanitize_clip_btn.setEnabled(False)
            return

        if st.has_sensitive_content:
            kind_lbl = "SCREENSHOT" if st.content_kind == "image" else "TEXT"
            self.state_badge.setText(f"SENSITIVE {kind_lbl} ({st.severity})")
            self.state_badge.setStyleSheet(severity_badge_style(st.severity))
            self.detail_lbl.setText(
                f"Detected {st.detection_count} sensitive item(s) in copied {kind_lbl.lower()} "
                f"[Categories: {', '.join(st.detected_categories)}] · Risk {st.risk_score}/100"
            )
            self.hints_box.setPlainText("\n".join(st.masked_hints))
            if st.content_kind == "image" and st.sanitized_image_png:
                self.clip_img_preview.setVisible(True)
                self.clip_img_preview.set_image_bytes(st.sanitized_image_png)
            else:
                self.clip_img_preview.setVisible(False)
            self.sanitize_clip_btn.setEnabled(True)
        else:
            self.state_badge.setText("PROTECTED · CLEAN")
            self.state_badge.setStyleSheet(status_pill_style(True))
            self.detail_lbl.setText(
                f"Last checked: {st.last_checked_at} · No sensitive text or screenshot currently on clipboard."
            )
            self.hints_box.setPlainText("")
            self.clip_img_preview.setVisible(False)
            self.sanitize_clip_btn.setEnabled(False)


# =============================================================================
# 5. Browser Protection Screen
# =============================================================================
class BrowserProtectionScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore) -> None:
        super().__init__()
        self.core = core
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)
        root.addLayout(
            _make_header(
                "Browser Upload & Paste Protection",
                "Connects the Chrome Manifest V3 extension to the localhost-only authenticated bridge (127.0.0.1:18765).",
            )
        )

        conn_card = make_card()
        cl = QVBoxLayout(conn_card)
        cl.setContentsMargins(16, 14, 16, 14)

        r1 = QHBoxLayout()
        self.bridge_lbl = QLabel("Local Bridge (127.0.0.1:18765):")
        self.bridge_pill = QLabel("Checking...")
        self.ext_lbl = QLabel("Chrome Extension:")
        self.ext_pill = QLabel("Checking...")
        r1.addWidget(self.bridge_lbl)
        r1.addWidget(self.bridge_pill)
        r1.addSpacing(20)
        r1.addWidget(self.ext_lbl)
        r1.addWidget(self.ext_pill)
        r1.addStretch()
        cl.addLayout(r1)

        cl.addWidget(QLabel("Local Bridge Authentication Token (X-PrivacyGuard-Token):"))
        tok_row = QHBoxLayout()
        self.tok_edit = QLineEdit(self.core.bridge_token)
        self.tok_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.tok_edit.setReadOnly(True)
        toggle_vis_btn = QPushButton("Show/Hide")
        toggle_vis_btn.clicked.connect(self._toggle_token_vis)
        copy_tok_btn = QPushButton("Copy Token")
        copy_tok_btn.clicked.connect(lambda: write_windows_clipboard_text(self.core.bridge_token))
        rotate_btn = QPushButton("Rotate Token")
        rotate_btn.clicked.connect(self._rotate_token)
        tok_row.addWidget(self.tok_edit, 1)
        tok_row.addWidget(toggle_vis_btn)
        tok_row.addWidget(copy_tok_btn)
        tok_row.addWidget(rotate_btn)
        cl.addLayout(tok_row)

        ext_dir = Path(__file__).resolve().parent.parent.parent / "browser_extension"
        ext_info = QLabel(
            f"Unpacked Extension Directory: {ext_dir}\n"
            "Load in Chrome/Edge → Extensions → Enable Developer Mode → Load Unpacked → Select 'browser_extension'."
        )
        ext_info.setWordWrap(True)
        ext_info.setObjectName("MutedText")
        cl.addWidget(ext_info)

        demo_row = QHBoxLayout()
        open_demo_btn = QPushButton("Open Controlled Demo & Payload Verification Portal (127.0.0.1:18766)")
        open_demo_btn.setObjectName("PrimaryButton")
        open_demo_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(
                QUrl(f"http://{self.core.config.demo_host}:{self.core.config.demo_port}")
            )
        )
        demo_row.addWidget(open_demo_btn)
        demo_row.addStretch()
        cl.addLayout(demo_row)
        root.addWidget(conn_card)

        lim_card = make_card()
        ll = QVBoxLayout(lim_card)
        ll.setContentsMargins(16, 14, 16, 14)
        ll_hdr = QLabel("Supported Workflows & Fail-Closed Guarantees")
        ll_hdr.setObjectName("SectionHeader")
        ll_body = QLabel(
            "• Supported Uploads: Standard HTML <input type='file'> selections and <form> submissions on HTTP/HTTPS pages.\n"
            "• Supported Formats: TXT, CSV, PDF, DOCX, PNG, JPG/JPEG. Unsupported formats trigger an explicit warning.\n"
            "• Fail-Closed Safety: If the local scanner errors or times out on a protected file, the upload is blocked—never silently allowed.\n"
            "• Unsupported Mechanisms: Browser-internal pages (chrome://, edge://), non-DOM WebRTC/raw canvas streams, and native desktop FTP/mail clients."
        )
        ll_body.setWordWrap(True)
        ll_body.setObjectName("MutedText")
        ll.addWidget(ll_hdr)
        ll.addWidget(ll_body)
        root.addWidget(lim_card)
        root.addStretch()

    def _toggle_token_vis(self) -> None:
        if self.tok_edit.echoMode() == QLineEdit.EchoMode.Password:
            self.tok_edit.setEchoMode(QLineEdit.EchoMode.Normal)
        else:
            self.tok_edit.setEchoMode(QLineEdit.EchoMode.Password)

    def _rotate_token(self) -> None:
        new_tok = self.core.config.rotate_bridge_token()
        self.core.sync_extension_bootstrap()
        self.tok_edit.setText(new_tok)
        QMessageBox.information(
            self, "Bridge Token Rotated", "Generated a new local bridge token and updated extension bootstrap."
        )

    def refresh_data(self) -> None:
        st = self.core.get_system_protection_status()
        b_ok = bool(st["browser_bridge_active"])
        e_ok = bool(st["browser_extension_connected"])
        self.bridge_pill.setText("LISTENING (LOCALHOST)" if b_ok else "OFFLINE")
        self.bridge_pill.setStyleSheet(status_pill_style(b_ok))
        self.ext_pill.setText("CONNECTED" if e_ok else "AWAITING HEARTBEAT")
        self.ext_pill.setStyleSheet(status_pill_style(e_ok, warn_if_false=True))


# =============================================================================
# 6. Browser-Agent Firewall Screen (PS-09 Core Module D)
# =============================================================================
class BrowserAgentFirewallScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, runner: TaskRunner, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.runner = runner
        self.notify_refresh = notify_refresh
        self._raw_screenshot_bytes: Optional[bytes] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(10)
        root.addLayout(
            _make_header(
                "Browser-Agent Privacy Firewall (PS-09)",
                "Pre-transmission local gateway: intercepts agent text & screenshots, runs local NER + OCR + face blurring, and transmits ONLY sanitized payloads.",
            )
        )

        top_bar = QHBoxLayout()
        load_syn_btn = QPushButton("Load Synthetic Agent Payload + KYC Face Screenshot (Demo 5)")
        load_syn_btn.clicked.connect(self._load_synthetic_demo5)
        load_img_btn = QPushButton("Attach Custom Screenshot...")
        load_img_btn.clicked.connect(self._browse_screenshot)

        self.mask_combo = QComboBox()
        self.mask_combo.addItems(["blur", "mask"])
        self.forward_chk = QCheckBox("Transmit Sanitized Payload to Local Test Server (127.0.0.1:18766)")
        self.forward_chk.setChecked(True)

        run_btn = QPushButton("Intercept, Redact & Transmit Sanitized")
        run_btn.setObjectName("PrimaryButton")
        run_btn.clicked.connect(self._execute_agent_gateway)

        top_bar.addWidget(load_syn_btn)
        top_bar.addWidget(load_img_btn)
        top_bar.addWidget(QLabel("Image Redaction:"))
        top_bar.addWidget(self.mask_combo)
        top_bar.addWidget(self.forward_chk)
        top_bar.addStretch()
        top_bar.addWidget(run_btn)
        root.addLayout(top_bar)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        # Text comparison row
        txt_split = QSplitter(Qt.Orientation.Horizontal)
        orig_card = make_card()
        ol = QVBoxLayout(orig_card)
        ol.setContentsMargins(10, 10, 10, 10)
        ol.addWidget(QLabel("1. Outgoing Browser-Agent Raw Text (Stays Strictly Local)"))
        self.raw_text_edit = QPlainTextEdit()
        syn_aadhaar = make_synthetic_aadhaar("48291037462")
        self.raw_text_edit.setPlainText(
            f"My name is Rahul. My PAN is ABCDE1234F, Aadhaar is {syn_aadhaar}, "
            "mobile is +91 98765 43210, email is rahul@example.com, and key is sk-proj-SyntheticDemoSecretKey9876543210."
        )
        ol.addWidget(self.raw_text_edit)

        san_card = make_card()
        sl = QVBoxLayout(san_card)
        sl.setContentsMargins(10, 10, 10, 10)
        sl.addWidget(QLabel("2. Sanitized Payload Released Through Firewall & Server Receipt"))
        self.sanitized_out_edit = QPlainTextEdit()
        self.sanitized_out_edit.setReadOnly(True)
        self.sanitized_out_edit.setPlaceholderText("Sanitized text and verbatim destination server receipt appear here...")
        sl.addWidget(self.sanitized_out_edit)

        txt_split.addWidget(orig_card)
        txt_split.addWidget(san_card)
        root.addWidget(txt_split, 1)

        # Screenshot comparison row
        img_split = QSplitter(Qt.Orientation.Horizontal)
        i1 = make_card()
        i1l = QVBoxLayout(i1)
        i1l.setContentsMargins(10, 8, 10, 8)
        i1l.addWidget(QLabel("Original Agent Screenshot (Local Memory Only)"))
        self.orig_img_lbl = ScaledImagePreview("Click 'Load Synthetic Agent Payload + KYC Face Screenshot' to attach")
        i1l.addWidget(self.orig_img_lbl, 1)

        i2 = make_card()
        i2l = QVBoxLayout(i2)
        i2l.setContentsMargins(10, 8, 10, 8)
        i2l.addWidget(QLabel("Sanitized Screenshot (OCR Regions & Faces Blurred/Masked)"))
        self.clean_img_lbl = ScaledImagePreview("Sanitized screenshot output")
        i2l.addWidget(self.clean_img_lbl, 1)

        img_split.addWidget(i1)
        img_split.addWidget(i2)
        root.addWidget(img_split, 1)

    def _load_synthetic_demo5(self) -> None:
        syn_aadhaar = make_synthetic_aadhaar("48291037462")
        self.raw_text_edit.setPlainText(
            f"Agent Webpage Summary: Customer Rahul Sharma verified KYC with PAN ABCDE1234F, "
            f"Aadhaar {syn_aadhaar}, email rahul@example.com, phone +91 98765 43210, "
            f"and token sk-proj-SyntheticDemoSecretKey9876543210."
        )
        png = generate_synthetic_agent_screenshot_png(self.core, synthetic_aadhaar=syn_aadhaar)
        self._raw_screenshot_bytes = png
        self.orig_img_lbl.set_image_bytes(png)
        self.clean_img_lbl.set_image_bytes(None, "Click 'Intercept, Redact & Transmit Sanitized'")

    def _browse_screenshot(self) -> None:
        p, _ = QFileDialog.getOpenFileName(
            self, "Select Screenshot Image", str(Path.cwd()), "Images (*.png *.jpg *.jpeg)"
        )
        if not p:
            return
        raw = Path(p).read_bytes()
        self._raw_screenshot_bytes = raw
        self.orig_img_lbl.set_image_bytes(raw)

    def _execute_agent_gateway(self) -> None:
        raw_txt = self.raw_text_edit.toPlainText()
        shot_bytes = self._raw_screenshot_bytes
        mask_mode = self.mask_combo.currentText()
        do_forward = self.forward_chk.isChecked()
        self.progress.setVisible(True)

        def _work() -> Dict[str, Any]:
            bridge_url = f"http://{self.core.config.bridge_host}:{self.core.config.bridge_port}/api/v1/agent/intercept"
            dest_url = f"http://{self.core.config.demo_host}:{self.core.config.demo_port}/demo/receive-agent"
            shot_b64 = base64.b64encode(shot_bytes).decode("ascii") if shot_bytes else None
            with httpx.Client(timeout=30.0) as client:
                r = client.post(
                    bridge_url,
                    headers={"X-PrivacyGuard-Token": self.core.bridge_token},
                    json={
                        "agent_name": "DesktopAgentSimulator",
                        "task_description": "Summarize customer page & transmit screenshot",
                        "page_url": "http://127.0.0.1:18766/#agent-sim",
                        "text_payload": raw_txt,
                        "screenshot_b64": shot_b64,
                        "mask_mode": mask_mode,
                        "forward_to_destination": do_forward,
                        "destination_url": dest_url if do_forward else None,
                        "user_approved": True,
                    },
                )
                r.raise_for_status()
                return r.json()

        def _done(resp: Dict[str, Any]) -> None:
            self.progress.setVisible(False)
            san_env = resp.get("sanitized_payload", {})
            san_txt = san_env.get("sanitized_text", "")
            cats = ", ".join(resp.get("detected_categories", [])) or "None"
            receipt = resp.get("destination_receipt", {})
            srv_rec = receipt.get("server_record", {}) if isinstance(receipt, dict) else {}

            report = [
                f"=== PRIVACYGUARD GATEWAY RESULT ===",
                f"Risk Score Before Redaction: {resp.get('risk', {}).get('score', 0)}/100 ({resp.get('risk', {}).get('severity', 'NONE')})",
                f"Detected Categories: {cats}",
                f"Total Entities/Regions Masked: {resp.get('total_detections', 0)} (Faces Blurred: {resp.get('faces_detected', 0)})",
                "",
                "=== SANITIZED TEXT PAYLOAD ===",
                san_txt,
            ]
            if srv_rec:
                report.extend(
                    [
                        "",
                        "=== VERBATIM PAYLOAD RECEIVED BY DESTINATION SERVER (127.0.0.1:18766) ===",
                        f"Endpoint: {srv_rec.get('endpoint')} at {srv_rec.get('timestamp')}",
                        f"Received Text: {srv_rec.get('received_text_content')}",
                    ]
                )
            self.sanitized_out_edit.setPlainText("\n".join(report))

            clean_b64 = san_env.get("sanitized_screenshot_b64")
            if clean_b64:
                self.clean_img_lbl.set_image_bytes(base64.b64decode(clean_b64))
            self.notify_refresh()

        def _err(msg: str) -> None:
            self.progress.setVisible(False)
            QMessageBox.critical(self, "Agent Firewall Error", msg)

        self.runner.run(_work, _done, _err)
