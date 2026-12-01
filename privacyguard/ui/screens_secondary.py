"""Secondary PySide6 screens: Teach PrivacyGuard, Custom Rules, Audit Logs, Settings, Status, About."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.detection.custom_recognizer import validate_custom_regex
from privacyguard.models import (
    CustomSensitivityRule,
    MatchMode,
    RedactionStyle,
    Severity,
)
from privacyguard.ui.screens_primary import _make_header
from privacyguard.ui.widgets import InteractiveRegionSelector, make_card, status_pill_style
from privacyguard.ui.workers import TaskRunner


# =============================================================================
# 7. Teach PrivacyGuard Screen (Personal Sensitivity Learning Engine)
# =============================================================================
class TeachPrivacyGuardScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, runner: TaskRunner, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.runner = runner
        self.notify_refresh = notify_refresh
        self._loaded_doc_image: Optional[bytes] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)
        root.addLayout(
            _make_header(
                "Teach PrivacyGuard — Personal Sensitivity Engine",
                "Teach PrivacyGuard what YOU consider confidential (names, project codes, custom patterns, or document regions). Stored encrypted locally in SQLite — no cloud training or external API calls.",
            )
        )

        tabs = QTabWidget()
        tabs.addTab(self._build_method1_tab(), "Method 1 — Custom Text / Identifier")
        tabs.addTab(self._build_method2_tab(), "Method 2 — Mark Image / Document Region")
        tabs.addTab(self._build_method3_tab(), "Method 3 — Advanced Pattern / Regex & Tester")
        root.addWidget(tabs, 1)

    def _build_method1_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)

        self.m1_label = QLineEdit()
        self.m1_label.setPlaceholderText("e.g., Project Titan Codename or Family Member Name")
        self.m1_value = QLineEdit()
        self.m1_value.setPlaceholderText("e.g., PRJ-TITAN-9042")
        self.m1_category = QComboBox()
        self.m1_category.setEditable(True)
        self.m1_category.addItems(
            [
                "PROJECT_CODE",
                "CONFIDENTIAL_PHRASE",
                "PERSONAL_NAME",
                "PERSONAL_PHONE",
                "PERSONAL_ADDRESS",
                "EMPLOYEE_ID",
            ]
        )
        self.m1_mode = QComboBox()
        self.m1_mode.addItems(
            [
                MatchMode.CASE_INSENSITIVE.value,
                MatchMode.EXACT.value,
                MatchMode.WHOLE_WORD.value,
                MatchMode.PARTIAL.value,
            ]
        )
        self.m1_sev = QComboBox()
        self.m1_sev.addItems(["HIGH", "CRITICAL", "MEDIUM", "LOW"])
        self.m1_style = QComboBox()
        self.m1_style.addItems(
            [
                RedactionStyle.PLACEHOLDER.value,
                RedactionStyle.FULL_MASK.value,
                RedactionStyle.PARTIAL_MASK.value,
            ]
        )
        self.m1_notes = QLineEdit()
        self.m1_notes.setPlaceholderText("Optional context note...")

        form.addRow("Rule Friendly Name:", self.m1_label)
        form.addRow("Sensitive Word / Phrase / Code:", self.m1_value)
        form.addRow("Custom Category Tag:", self.m1_category)
        form.addRow("Matching Behavior:", self.m1_mode)
        form.addRow("Sensitivity Level:", self.m1_sev)
        form.addRow("Redaction Style:", self.m1_style)
        form.addRow("Notes:", self.m1_notes)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        demo_fill_btn = QPushButton("Pre-Fill Demo 6 Example (PRJ-TITAN-9042)")
        demo_fill_btn.clicked.connect(self._prefill_demo6)
        save_btn = QPushButton("Save Personal Sensitivity Rule")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_method1)
        btn_row.addWidget(demo_fill_btn)
        btn_row.addStretch()
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)
        layout.addStretch()
        return w

    def _build_method2_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(10)

        top = QHBoxLayout()
        import_btn = QPushButton("Import Image or PDF Document...")
        import_btn.setObjectName("PrimaryButton")
        import_btn.clicked.connect(self._import_doc_for_marking)
        hint = QLabel(
            "Drag a rectangle over any sensitive text/stamp. Local OCR extracts reusable text patterns (note: arbitrary non-text visuals cannot be matched across unrelated photos without text)."
        )
        hint.setWordWrap(True)
        hint.setObjectName("MutedText")
        top.addWidget(import_btn)
        top.addWidget(hint, 1)
        layout.addLayout(top)

        self.region_selector = InteractiveRegionSelector()
        self.region_selector.regionSelected.connect(self._on_region_marked)
        layout.addWidget(self.region_selector, 1)

        bottom = QHBoxLayout()
        self.m2_extracted = QLineEdit()
        self.m2_extracted.setPlaceholderText("OCR-extracted text from marked region (editable before saving)...")
        self.m2_cat = QComboBox()
        self.m2_cat.setEditable(True)
        self.m2_cat.addItems(["DOCUMENT_STAMP", "PROJECT_CODE", "CUSTOM_ID", "CONFIDENTIAL_REGION"])
        save_m2_btn = QPushButton("Teach Extracted Pattern")
        save_m2_btn.setObjectName("SuccessButton")
        save_m2_btn.clicked.connect(self._save_method2)

        bottom.addWidget(QLabel("Extracted Pattern:"))
        bottom.addWidget(self.m2_extracted, 1)
        bottom.addWidget(QLabel("Category:"))
        bottom.addWidget(self.m2_cat)
        bottom.addWidget(save_m2_btn)
        layout.addLayout(bottom)
        return w

    def _build_method3_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(10)

        form = QFormLayout()
        self.m3_label = QLineEdit()
        self.m3_label.setPlaceholderText("e.g., Internal Ticket Pattern (FIN-XXXX)")
        self.m3_pattern = QLineEdit()
        self.m3_pattern.setPlaceholderText(r"e.g., \bFIN-\d{4,6}\b")
        self.m3_mode = QComboBox()
        self.m3_mode.addItems(
            [
                MatchMode.REGEX.value,
                MatchMode.WHOLE_WORD.value,
                MatchMode.EXACT.value,
                MatchMode.CASE_INSENSITIVE.value,
                MatchMode.PARTIAL.value,
            ]
        )
        self.m3_cat = QLineEdit("INTERNAL_CODE")
        self.m3_sev = QComboBox()
        self.m3_sev.addItems(["HIGH", "CRITICAL", "MEDIUM", "LOW"])
        self.m3_style = QComboBox()
        self.m3_style.addItems(
            [
                RedactionStyle.PLACEHOLDER.value,
                RedactionStyle.FULL_MASK.value,
                RedactionStyle.PARTIAL_MASK.value,
            ]
        )
        form.addRow("Rule Label:", self.m3_label)
        form.addRow("Pattern / Safe Regex:", self.m3_pattern)
        form.addRow("Match Mode:", self.m3_mode)
        form.addRow("Category:", self.m3_cat)
        form.addRow("Sensitivity:", self.m3_sev)
        form.addRow("Redaction Style:", self.m3_style)
        layout.addLayout(form)

        layout.addWidget(QLabel("Interactive Rule Test Sandbox (Test before or after saving):"))
        self.m3_sample = QPlainTextEdit()
        self.m3_sample.setPlainText("Sample memo: Please review ticket FIN-8842 before Tuesday.")
        self.m3_sample.setMaximumHeight(75)
        layout.addWidget(self.m3_sample)

        self.m3_output = QPlainTextEdit()
        self.m3_output.setReadOnly(True)
        self.m3_output.setMaximumHeight(75)
        self.m3_output.setPlaceholderText("Rule test result appears here...")
        layout.addWidget(self.m3_output)

        btns = QHBoxLayout()
        test_btn = QPushButton("Test Rule Against Sample")
        test_btn.clicked.connect(self._test_method3_rule)
        save_btn = QPushButton("Save Custom Rule")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_method3)
        btns.addWidget(test_btn)
        btns.addStretch()
        btns.addWidget(save_btn)
        layout.addLayout(btns)
        return w

    def _prefill_demo6(self) -> None:
        self.m1_label.setText("Confidential Titan Project Code")
        self.m1_value.setText("PRJ-TITAN-9042")
        self.m1_category.setCurrentText("PROJECT_CODE")
        self.m1_mode.setCurrentText(MatchMode.CASE_INSENSITIVE.value)
        self.m1_sev.setCurrentText("CRITICAL")

    def _save_method1(self) -> None:
        pat = self.m1_value.text().strip()
        if not pat:
            QMessageBox.warning(self, "Validation", "Enter a sensitive word, phrase, or code to protect.")
            return
        rid = self.core.db.add_custom_rule(
            label=self.m1_label.text().strip() or f"Custom {self.m1_category.currentText()}",
            pattern=pat,
            category=self.m1_category.currentText(),
            match_mode=self.m1_mode.currentText(),
            sensitivity_level=self.m1_sev.currentText(),
            redaction_style=self.m1_style.currentText(),
            source_method="custom_text",
            notes=self.m1_notes.text().strip(),
        )
        self.core.db.log_audit_event(
            event_type="CUSTOM_RULE_CREATED",
            workflow="teach_privacyguard",
            source_ref=f"Rule #{rid}",
            detected_categories=[f"CUSTOM:{self.m1_category.currentText()}"],
            action_taken="RULE_SAVED_ENCRYPTED",
            processing_result="SUCCESS",
            forbidden_raw_values=[pat],
        )
        self.m1_value.clear()
        self.notify_refresh()
        QMessageBox.information(
            self,
            "Rule Taught Successfully",
            f"Saved Rule #{rid} locally (encrypted with DPAPI). Every future file, clipboard, upload, and agent scan will now detect it.",
        )

    def _import_doc_for_marking(self) -> None:
        p, _ = QFileDialog.getOpenFileName(
            self,
            "Select Image or PDF Document",
            str(Path.cwd()),
            "Images & PDFs (*.png *.jpg *.jpeg *.pdf)",
        )
        if not p:
            return
        fp = Path(p)
        if fp.suffix.lower() == ".pdf":
            import pymupdf as fitz

            doc = fitz.open(str(fp))
            try:
                if len(doc) == 0:
                    return
                pix = doc[0].get_pixmap(dpi=150)
                img_bytes = pix.tobytes("png")
            finally:
                doc.close()
        else:
            img_bytes = fp.read_bytes()

        self._loaded_doc_image = img_bytes
        self.region_selector.load_image_bytes(img_bytes)

    def _on_region_marked(self, x: int, y: int, w: int, h: int) -> None:
        if not self._loaded_doc_image:
            return
        raw_img = self._loaded_doc_image
        self.m2_extracted.setText("Extracting OCR text from selected region...")
        self.runner.run(
            lambda: self.core.engine.vision.extract_text_from_region(raw_img, x, y, w, h),
            lambda txt: self.m2_extracted.setText(txt.replace("\n", " ").strip()),
            lambda err: QMessageBox.warning(self, "OCR Region Error", err),
        )

    def _save_method2(self) -> None:
        pat = self.m2_extracted.text().strip()
        if not pat:
            QMessageBox.warning(
                self, "No Pattern Extracted", "Drag a region containing readable text or enter the extracted pattern."
            )
            return
        rid = self.core.db.add_custom_rule(
            label=f"Document Region ({self.m2_cat.currentText()})",
            pattern=pat,
            category=self.m2_cat.currentText(),
            match_mode=MatchMode.CASE_INSENSITIVE.value,
            sensitivity_level=Severity.HIGH.value,
            redaction_style=RedactionStyle.PLACEHOLDER.value,
            source_method="custom_image",
        )
        self.core.db.log_audit_event(
            event_type="CUSTOM_RULE_CREATED",
            workflow="teach_privacyguard_image",
            source_ref=f"Rule #{rid}",
            detected_categories=[f"CUSTOM:{self.m2_cat.currentText()}"],
            action_taken="IMAGE_OCR_RULE_SAVED",
            processing_result="SUCCESS",
            forbidden_raw_values=[pat],
        )
        self.m2_extracted.clear()
        self.notify_refresh()
        QMessageBox.information(self, "Visual OCR Pattern Saved", f"Saved Rule #{rid} from marked region.")

    def _test_method3_rule(self) -> None:
        pat = self.m3_pattern.text().strip()
        mode = self.m3_mode.currentText()
        if mode == MatchMode.REGEX.value:
            ok, reason = validate_custom_regex(pat)
            if not ok:
                self.m3_output.setPlainText(f"Validation Failed: {reason}")
                return
        temp_rule = CustomSensitivityRule(
            id=0,
            label=self.m3_label.text() or "PreviewRule",
            pattern=pat,
            category=self.m3_cat.text().strip() or "CUSTOM",
            match_mode=MatchMode(mode),
            sensitivity_level=Severity(self.m3_sev.currentText()),
            redaction_style=RedactionStyle(self.m3_style.currentText()),
        )
        res = self.core.engine.scan_text(
            self.m3_sample.toPlainText(),
            extra_rules=[temp_rule],
            enable_ner=False,
            record_rule_hits=False,
        )
        custom_hits = [m for m in res.matches if m.detector_source == "custom_rule"]
        self.m3_output.setPlainText(
            f"Matches Found: {len(custom_hits)} | Sanitized Output:\n{res.sanitized_text}"
        )

    def _save_method3(self) -> None:
        pat = self.m3_pattern.text().strip()
        mode = self.m3_mode.currentText()
        if mode == MatchMode.REGEX.value:
            ok, reason = validate_custom_regex(pat)
            if not ok:
                QMessageBox.warning(self, "Invalid Regex", reason)
                return
        elif not pat:
            QMessageBox.warning(self, "Validation", "Pattern cannot be empty.")
            return
        cat = self.m3_cat.text().strip() or "INTERNAL_CODE"
        rid = self.core.db.add_custom_rule(
            label=self.m3_label.text().strip() or f"Pattern {cat}",
            pattern=pat,
            category=cat,
            match_mode=mode,
            sensitivity_level=self.m3_sev.currentText(),
            redaction_style=self.m3_style.currentText(),
            source_method="custom_rule",
        )
        self.core.db.log_audit_event(
            event_type="CUSTOM_RULE_CREATED",
            workflow="teach_privacyguard_rule",
            source_ref=f"Rule #{rid}",
            detected_categories=[f"CUSTOM:{cat.upper()}"],
            action_taken="PATTERN_RULE_SAVED",
            processing_result="SUCCESS",
            forbidden_raw_values=[pat],
        )
        self.notify_refresh()
        QMessageBox.information(self, "Rule Saved", f"Saved custom rule #{rid}.")


# =============================================================================
# 8. Custom Sensitivity Rules Management Screen
# =============================================================================
class CustomRulesScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore, notify_refresh: Callable[[], None]) -> None:
        super().__init__()
        self.core = core
        self.notify_refresh = notify_refresh
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)
        root.addLayout(
            _make_header(
                "Custom Sensitivity Rules & Match History",
                "Manage, edit, enable/disable, test, or delete personal sensitivity rules stored in SQLite.",
            )
        )

        splitter = QSplitter(Qt.Orientation.Vertical)

        top_card = make_card()
        tl = QVBoxLayout(top_card)
        tl.setContentsMargins(12, 12, 12, 12)

        self.rules_table = QTableWidget(0, 8)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.rules_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.rules_table.setHorizontalHeaderLabels(
            ["ID", "Label", "Masked Hint", "Category", "Mode", "Severity", "Matches", "Enabled"]
        )
        self.rules_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tl.addWidget(self.rules_table)

        act_row = QHBoxLayout()
        btn_toggle = QPushButton("Enable / Disable Selected")
        btn_toggle.clicked.connect(self._toggle_selected)
        btn_edit = QPushButton("Edit Selected Rule...")
        btn_edit.clicked.connect(self._edit_selected)
        btn_del = QPushButton("Delete Selected Rule")
        btn_del.setObjectName("DangerButton")
        btn_del.clicked.connect(self._delete_selected)
        act_row.addWidget(btn_toggle)
        act_row.addWidget(btn_edit)
        act_row.addWidget(btn_del)
        act_row.addStretch()
        tl.addLayout(act_row)
        splitter.addWidget(top_card)

        bottom_split = QSplitter(Qt.Orientation.Horizontal)

        hist_card = make_card()
        hl = QVBoxLayout(hist_card)
        hl.setContentsMargins(12, 12, 12, 12)
        hl.addWidget(QLabel("Rule Matching History"))
        self.hist_table = QTableWidget(0, 4)
        self.hist_table.setAlternatingRowColors(True)
        self.hist_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.hist_table.setHorizontalHeaderLabels(["Timestamp", "Rule", "Workflow", "Source"])
        self.hist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        hl.addWidget(self.hist_table)

        test_card = make_card()
        tst = QVBoxLayout(test_card)
        tst.setContentsMargins(12, 12, 12, 12)
        tst.addWidget(QLabel("Test All Enabled Rules Against Sample Content"))
        self.sample_in = QPlainTextEdit()
        self.sample_in.setPlaceholderText("Enter sample text containing your custom sensitive terms...")
        tst_btn = QPushButton("Run Local Rule Test")
        tst_btn.setObjectName("PrimaryButton")
        tst_btn.clicked.connect(self._run_live_test)
        self.sample_out = QPlainTextEdit()
        self.sample_out.setReadOnly(True)
        tst.addWidget(self.sample_in, 1)
        tst.addWidget(tst_btn)
        tst.addWidget(self.sample_out, 1)

        bottom_split.addWidget(hist_card)
        bottom_split.addWidget(test_card)
        splitter.addWidget(bottom_split)
        splitter.setSizes([300, 260])
        root.addWidget(splitter, 1)

    def _selected_rule_id(self) -> Optional[int]:
        sel = self.rules_table.selectedItems()
        if not sel:
            return None
        return int(sel[0].data(Qt.ItemDataRole.UserRole))

    def refresh_data(self) -> None:
        rows = self.core.db.list_custom_rules_display()
        self.rules_table.setRowCount(len(rows))
        for idx, r in enumerate(rows):
            vals = [
                str(r["id"]),
                r["label"],
                r["pattern_display_hint"],
                r["category"],
                r["match_mode"],
                r["sensitivity_level"],
                str(r["match_count"]),
                "Yes" if r["enabled"] else "Disabled",
            ]
            for c_i, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.ItemDataRole.UserRole, int(r["id"]))
                self.rules_table.setItem(idx, c_i, item)

        hist = self.core.db.list_rule_match_history(limit=60)
        self.hist_table.setRowCount(len(hist))
        for idx, h in enumerate(hist):
            vals = [
                h["matched_at"].replace("T", " ")[:19],
                f"{h['rule_label']} ({h['rule_category']})",
                h["workflow"],
                h["source_ref"],
            ]
            for c_i, val in enumerate(vals):
                self.hist_table.setItem(idx, c_i, QTableWidgetItem(val))

    def _toggle_selected(self) -> None:
        rid = self._selected_rule_id()
        if rid is None:
            return
        rule = self.core.db.get_custom_rule(rid)
        if not rule:
            return
        self.core.db.update_custom_rule(rid, enabled=not rule.enabled)
        self.refresh_data()
        self.notify_refresh()

    def _edit_selected(self) -> None:
        rid = self._selected_rule_id()
        if rid is None:
            return
        rule = self.core.db.get_custom_rule(rid)
        if not rule:
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Edit Custom Rule #{rid}")
        dlg.setMinimumWidth(420)
        form = QFormLayout(dlg)

        lbl_ed = QLineEdit(rule.label)
        pat_ed = QLineEdit(rule.pattern)
        cat_ed = QLineEdit(rule.category)
        mode_cb = QComboBox()
        mode_cb.addItems([m.value for m in MatchMode])
        mode_cb.setCurrentText(rule.match_mode.value)
        sev_cb = QComboBox()
        sev_cb.addItems(["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        sev_cb.setCurrentText(rule.sensitivity_level.value)

        form.addRow("Label:", lbl_ed)
        form.addRow("Pattern:", pat_ed)
        form.addRow("Category:", cat_ed)
        form.addRow("Match Mode:", mode_cb)
        form.addRow("Severity:", sev_cb)

        btn_row = QHBoxLayout()
        save_b = QPushButton("Save Changes")
        save_b.setObjectName("PrimaryButton")
        cancel_b = QPushButton("Cancel")
        save_b.clicked.connect(dlg.accept)
        cancel_b.clicked.connect(dlg.reject)
        btn_row.addWidget(save_b)
        btn_row.addWidget(cancel_b)
        form.addRow(btn_row)

        if dlg.exec() == QDialog.DialogCode.Accepted:
            new_pat = pat_ed.text().strip()
            if not new_pat:
                return
            if mode_cb.currentText() == MatchMode.REGEX.value:
                ok, reason = validate_custom_regex(new_pat)
                if not ok:
                    QMessageBox.warning(self, "Invalid Regex", reason)
                    return
            self.core.db.update_custom_rule(
                rid,
                label=lbl_ed.text().strip(),
                pattern=new_pat,
                category=cat_ed.text().strip(),
                match_mode=mode_cb.currentText(),
                sensitivity_level=sev_cb.currentText(),
            )
            self.refresh_data()
            self.notify_refresh()

    def _delete_selected(self) -> None:
        rid = self._selected_rule_id()
        if rid is None:
            return
        ans = QMessageBox.question(self, "Delete Custom Rule", f"Delete custom rule #{rid}?")
        if ans == QMessageBox.StandardButton.Yes:
            self.core.db.delete_custom_rule(rid)
            self.refresh_data()
            self.notify_refresh()

    def _run_live_test(self) -> None:
        txt = self.sample_in.toPlainText()
        res = self.core.engine.scan_text(txt, workflow="rule_test", record_rule_hits=False)
        cats = ", ".join(res.detected_categories) or "None"
        self.sample_out.setPlainText(
            f"Detected ({len(res.matches)}): [{cats}]\nSanitized:\n{res.sanitized_text}"
        )


# =============================================================================
# 9. Audit Logs Screen
# =============================================================================
class AuditLogsScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore) -> None:
        super().__init__()
        self.core = core
        self._current_logs = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)
        root.addLayout(
            _make_header(
                "Tamper-Evident Local Security Audit Log",
                "Records timestamps, workflows, categories, risk scores, redactions, and user overrides — raw sensitive values are strictly scrubbed before storage.",
            )
        )

        filter_card = make_card()
        fl = QHBoxLayout(filter_card)
        fl.setContentsMargins(12, 10, 12, 10)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search filename, category, workflow, or action...")
        self.search_edit.textChanged.connect(lambda _t: self.refresh_data())

        self.wf_combo = QComboBox()
        self.wf_combo.addItems(
            ["ALL", "file_download", "manual_scan", "quarantine", "clipboard", "browser_paste", "browser_upload", "browser_agent", "teach_privacyguard"]
        )
        self.wf_combo.currentTextChanged.connect(lambda _t: self.refresh_data())

        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
        self.sev_combo.currentTextChanged.connect(lambda _t: self.refresh_data())

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_data)

        fl.addWidget(self.search_edit, 1)
        fl.addWidget(QLabel("Workflow:"))
        fl.addWidget(self.wf_combo)
        fl.addWidget(QLabel("Severity:"))
        fl.addWidget(self.sev_combo)
        fl.addWidget(refresh_btn)
        root.addWidget(filter_card)

        self.table = QTableWidget(0, 9)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Timestamp", "Event", "Workflow", "Source", "Categories", "Severity", "Redacted?", "Override?"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._on_select)
        root.addWidget(self.table, 3)

        self.detail_box = QPlainTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setMaximumHeight(125)
        self.detail_box.setPlaceholderText("Select an audit event row to inspect structured metadata...")
        root.addWidget(self.detail_box, 1)

    def refresh_data(self) -> None:
        logs = self.core.db.query_audit_logs(
            workflow=self.wf_combo.currentText(),
            severity=self.sev_combo.currentText(),
            search_text=self.search_edit.text(),
            limit=250,
        )
        self._current_logs = logs
        self.table.setRowCount(len(logs))
        for idx, r in enumerate(logs):
            cats = ", ".join(r["detected_categories_list"]) or "—"
            vals = [
                str(r["id"]),
                r["timestamp"].replace("T", " ")[:19],
                r["event_type"],
                r["workflow"],
                r["source_ref"],
                cats,
                f"{r['severity']} ({r['risk_score']})",
                "Yes" if r["redaction_applied"] else "No",
                "YES" if r["user_override"] else "No",
            ]
            for c_i, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, idx)
                self.table.setItem(idx, c_i, cell)

    def _on_select(self) -> None:
        sel = self.table.selectedItems()
        if not sel:
            return
        idx = int(sel[0].data(Qt.ItemDataRole.UserRole))
        if 0 <= idx < len(self._current_logs):
            rec = dict(self._current_logs[idx])
            rec.pop("details_json", None)
            rec.pop("detected_categories", None)
            self.detail_box.setPlainText(json.dumps(rec, indent=2))


# =============================================================================
# 10. Settings Screen
# =============================================================================
class SettingsScreen(QWidget):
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
                "Protection Policy & Folder Monitoring Settings",
                "All preferences are persisted locally in SQLite and survive application restarts.",
            )
        )

        folder_card = make_card()
        fl = QVBoxLayout(folder_card)
        fl.setContentsMargins(16, 14, 16, 14)
        fl.addWidget(QLabel("Monitored Folders (Watchdog Automatic Download Protection):"))
        self.folder_list = QListWidget()
        self.folder_list.setMaximumHeight(120)
        for f in self.core.config.monitored_folders:
            self.folder_list.addItem(f)
        fl.addWidget(self.folder_list)

        f_btns = QHBoxLayout()
        add_f = QPushButton("Add Monitored Folder...")
        add_f.clicked.connect(self._add_folder)
        rem_f = QPushButton("Remove Selected")
        rem_f.clicked.connect(self._remove_folder)
        f_btns.addWidget(add_f)
        f_btns.addWidget(rem_f)
        f_btns.addStretch()
        fl.addLayout(f_btns)
        root.addWidget(folder_card)

        pol_card = make_card()
        pl = QFormLayout(pol_card)
        pl.setContentsMargins(16, 14, 16, 14)
        pl.setSpacing(12)

        self.chk_file_mon = QCheckBox("Enable real-time folder monitoring")
        self.chk_file_mon.setChecked(bool(self.core.db.get_setting("file_monitoring_enabled", True)))

        self.chk_auto_quar = QCheckBox("Vault & track risky downloaded files above threshold in Quarantine")
        self.chk_auto_quar.setChecked(bool(self.core.db.get_setting("auto_quarantine_enabled", True)))

        self.chk_strict_isolate = QCheckBox(
            "Isolate risky downloads: Move original out of Downloads into encrypted Vault (recommended)"
        )
        self.chk_strict_isolate.setChecked(bool(self.core.db.get_setting("strict_isolate_downloads", True)))

        self.spin_thresh = QSpinBox()
        self.spin_thresh.setRange(1, 95)
        self.spin_thresh.setValue(
            int(self.core.db.get_setting("quarantine_threshold_score", self.core.config.quarantine_threshold_score))
        )

        self.chk_clip = QCheckBox("Enable local Windows clipboard protection monitor")
        self.chk_clip.setChecked(bool(self.core.db.get_setting("clipboard_monitoring_enabled", True)))

        pl.addRow("Folder Watcher:", self.chk_file_mon)
        pl.addRow("Download Vaulting:", self.chk_auto_quar)
        pl.addRow("Strict Isolation:", self.chk_strict_isolate)
        pl.addRow("Quarantine Risk Score Threshold (1-95):", self.spin_thresh)
        pl.addRow("Clipboard Guard:", self.chk_clip)

        save_btn = QPushButton("Apply & Persist Settings")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_settings)
        pl.addRow("", save_btn)
        root.addWidget(pol_card)
        root.addStretch()

    def _add_folder(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Folder to Monitor", str(Path.home()))
        if d:
            existing = [self.folder_list.item(i).text() for i in range(self.folder_list.count())]
            if d not in existing:
                self.folder_list.addItem(d)

    def _remove_folder(self) -> None:
        row = self.folder_list.currentRow()
        if row >= 0:
            self.folder_list.takeItem(row)

    def _save_settings(self) -> None:
        folders = [self.folder_list.item(i).text() for i in range(self.folder_list.count())]
        self.core.config.monitored_folders = folders
        self.core.db.set_setting("monitored_folders", folders)
        self.core.db.set_setting("file_monitoring_enabled", self.chk_file_mon.isChecked())
        self.core.db.set_setting("auto_quarantine_enabled", self.chk_auto_quar.isChecked())
        self.core.db.set_setting("strict_isolate_downloads", self.chk_strict_isolate.isChecked())
        self.core.db.set_setting("quarantine_threshold_score", int(self.spin_thresh.value()))
        self.core.clipboard.set_enabled(self.chk_clip.isChecked())

        if self.chk_file_mon.isChecked():
            self.core.watcher.start(folders)
        else:
            self.core.watcher.stop()

        self.notify_refresh()
        QMessageBox.information(self, "Settings Saved", "Updated and persisted local protection policies.")


# =============================================================================
# 11. System / Protection Status Screen
# =============================================================================
class SystemStatusScreen(QWidget):
    def __init__(self, core: PrivacyGuardCore) -> None:
        super().__init__()
        self.core = core
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(12)
        root.addLayout(
            _make_header(
                "System & Local Model Protection Status",
                "Live operational verification of every PrivacyGuard subsystem — never displays green unless genuinely functioning.",
            )
        )

        card = make_card()
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 14, 14, 14)
        self.status_table = QTableWidget(0, 3)
        self.status_table.setAlternatingRowColors(True)
        self.status_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.status_table.setHorizontalHeaderLabels(["Subsystem / Model", "Live Status", "Technical Detail"])
        self.status_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        cl.addWidget(self.status_table)
        root.addWidget(card, 1)

    def refresh_data(self) -> None:
        st = self.core.get_system_protection_status()
        rows = [
            ("Desktop Detection Engine", st["desktop_engine"], "Regex + Verhoeff/Luhn/GSTIN Checksums + Custom Rules"),
            ("Folder Watchdog Monitor", st["file_monitoring_active"], ", ".join(st["monitored_folders"]) or "Stopped"),
            ("Windows Clipboard Monitor", st["clipboard_monitoring_active"], f"Enabled={st['clipboard_status']['enabled']}"),
            ("Local Security Bridge", st["browser_bridge_active"], st["browser_bridge_endpoint"] + " (127.0.0.1 only)"),
            ("Chrome Extension Connection", st["browser_extension_connected"], "Live heartbeat (<45s)" if st["browser_extension_connected"] else "No active browser heartbeat yet"),
            ("Browser-Agent Firewall Gateway", st["browser_agent_gateway_active"], "/api/v1/agent/intercept ready"),
            ("Controlled Demo Destination Server", st["demo_portal_active"], st["demo_portal_url"]),
            ("Local OCR Engine", st["ocr_available"], st["ocr_detail"]),
            ("Local NER Model", st["local_ner_available"], st["local_ner_detail"]),
            ("Local Face Detection Model", st["face_detection_available"], st["face_detection_detail"]),
            ("Offline & Zero-Cloud Guarantee", st["offline_ready"], "All inference local; cloud_transmission=False"),
        ]
        self.status_table.setRowCount(len(rows))
        for idx, (name, ok, detail) in enumerate(rows):
            self.status_table.setItem(idx, 0, QTableWidgetItem(name))
            state_txt = "OPERATIONAL" if ok else "INACTIVE / AWAITING"
            item_st = QTableWidgetItem(state_txt)
            item_st.setForeground(Qt.GlobalColor.green if ok else Qt.GlobalColor.yellow)
            self.status_table.setItem(idx, 1, item_st)
            self.status_table.setItem(idx, 2, QTableWidgetItem(str(detail)))


# =============================================================================
# 12. About Screen
# =============================================================================
class AboutScreen(QWidget):
    def __init__(self) -> None:
        super().__init__()
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)
        root.addLayout(
            _make_header(
                "PrivacyGuard AI — Your device's local privacy firewall.",
                "PS-09: On-Device PII & Credential Redactor for Browser Agents — Extended Local Multimodal Windows Firewall",
            )
        )

        card = make_card()
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 16, 18, 16)
        info = QPlainTextEdit()
        info.setReadOnly(True)
        info.setPlainText(
            "PRODUCT OVERVIEW\n"
            "PrivacyGuard AI protects sensitive personal identifiers, credentials, financial data, facial imagery, "
            "and user-defined confidential information strictly on-device before accidental exposure.\n\n"
            "FIVE CONNECTED PROTECTION LAYERS\n"
            "1. File Protection: Watchdog monitoring + stability checks + DPAPI/AES-256-GCM encrypted Quarantine Vault.\n"
            "2. Clipboard Protection: Real-time Windows clipboard inspection + Chrome MV3 paste interception.\n"
            "3. Upload Protection: Pre-transmission inspection of supported browser uploads with sanitized copy substitution.\n"
            "4. Browser-Agent Firewall (PS-09): Local NER + checksum + OCR + face-blur gateway releasing only sanitized payloads.\n"
            "5. Personal Sensitivity Engine ('Teach PrivacyGuard'): User-defined encrypted rules via text, region OCR, or regex.\n\n"
            "LOCAL AI MODELS & LIBRARIES\n"
            "• Named Entity Recognition: spaCy local model (en_core_web_sm) — inference only, never cloud-transmitted.\n"
            "• Optical Character Recognition: RapidOCR ONNX Runtime (local CPU).\n"
            "• Face Detection: OpenCV YuNet neural detector (face_detection_yunet_2023mar.onnx).\n"
            "• Cryptography: AES-256-GCM (`cryptography`) with master key sealed by Windows DPAPI (`CryptProtectData`).\n\n"
            "IMPORTANT TECHNICAL DISCLAIMERS & LIMITATIONS\n"
            "• Checksum Validation (Verhoeff / Luhn / GSTIN Mod-36): Confirms mathematical structural conformance only; "
            "it NEVER establishes that an identity document or payment card is genuine or belongs to any person.\n"
            "• Paste & Upload Scope: Enforced in supported HTTP/HTTPS browser inputs via the Chrome MV3 extension. "
            "OS-wide paste blocking across arbitrary native Windows apps and raw non-DOM sockets is intentionally out of scope.\n"
            "• Visual Recognition Scope: OCR & face detection protect readable text and standard human portraits, but cannot "
            "guarantee 100% recall on heavily occluded, low-resolution, or non-textual proprietary imagery."
        )
        cl.addWidget(info)
        root.addWidget(card, 1)
