"""Precision dark-mode design system and QSS stylesheet for PrivacyGuard AI."""

from __future__ import annotations

COLORS = {
    "bg_root": "#0b0d11",
    "bg_sidebar": "#0e1116",
    "bg_card": "#12161e",
    "bg_card_alt": "#161b25",
    "bg_input": "#080a0e",
    "border": "#1e2532",
    "border_focus": "#3b82f6",
    "text_primary": "#f1f4f9",
    "text_secondary": "#8c97a8",
    "text_muted": "#5f697a",
    "accent": "#2563eb",
    "accent_hover": "#3b82f6",
    "success": "#22c55e",
    "warning": "#eab308",
    "danger": "#ef4444",
    "critical": "#dc2626",
}

APP_STYLESHEET = """
QMainWindow, QWidget#RootContainer {
    background-color: #0b0d11;
    color: #f1f4f9;
    font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
    font-size: 13px;
}

QWidget {
    color: #f1f4f9;
    font-family: "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
}

QFrame#Sidebar {
    background-color: #0e1116;
    border-right: 1px solid #1b212d;
}

QPushButton#NavButton {
    background-color: transparent;
    color: #8c97a8;
    border: none;
    border-left: 2px solid transparent;
    border-radius: 5px;
    padding: 8px 12px;
    text-align: left;
    font-size: 12.5px;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: #141922;
    color: #e2e7f0;
}

QPushButton#NavButton[active="true"] {
    background-color: #171d28;
    color: #ffffff;
    border-left: 2px solid #3b82f6;
    font-weight: 600;
}

QFrame#Card {
    background-color: #12161e;
    border: 1px solid #1e2532;
    border-radius: 7px;
}

QFrame#SubCard {
    background-color: #0e1219;
    border: 1px solid #1b222e;
    border-radius: 6px;
}

QLabel#PageTitle {
    font-size: 19px;
    font-weight: 600;
    color: #f8fafc;
}

QLabel#PageSubtitle {
    font-size: 12.5px;
    color: #8490a3;
}

QLabel#SectionHeader {
    font-size: 13px;
    font-weight: 600;
    color: #dce2ec;
}

QLabel#MutedText {
    font-size: 12px;
    color: #7d899c;
}

QPushButton {
    background-color: #171c26;
    color: #dce2ec;
    border: 1px solid #262f40;
    border-radius: 5px;
    padding: 7px 13px;
    font-size: 12px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #1e2533;
    border-color: #38465e;
}

QPushButton:disabled {
    background-color: #10141b;
    color: #4b5565;
    border-color: #181e29;
}

QPushButton#PrimaryButton {
    background-color: #2563eb;
    border: 1px solid #3b82f6;
    color: #ffffff;
}

QPushButton#PrimaryButton:hover {
    background-color: #1d4ed8;
    border-color: #60a5fa;
}

QPushButton#DangerButton {
    background-color: #291316;
    border: 1px solid #7f1d1d;
    color: #fca5a5;
}

QPushButton#DangerButton:hover {
    background-color: #3f181c;
    border-color: #b91c1c;
}

QPushButton#SuccessButton {
    background-color: #0f291e;
    border: 1px solid #15803d;
    color: #86efac;
}

QPushButton#SuccessButton:hover {
    background-color: #143829;
    border-color: #22c55e;
}

QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox, QListWidget {
    background-color: #090b10;
    border: 1px solid #212938;
    border-radius: 5px;
    padding: 7px 10px;
    color: #edf1f7;
    selection-background-color: #2563eb;
}

QPlainTextEdit, QTextEdit {
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 12px;
}

QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #3b82f6;
}

QComboBox::drop-down {
    border: none;
    width: 22px;
}

QComboBox QAbstractItemView {
    background-color: #0f131b;
    border: 1px solid #283244;
    selection-background-color: #2563eb;
    color: #f1f4f9;
}

QTableWidget {
    background-color: #0c0f15;
    alternate-background-color: #10141c;
    border: 1px solid #1e2532;
    border-radius: 6px;
    gridline-color: #171d28;
    color: #dce2ec;
    font-size: 12px;
}

QTableWidget::item {
    padding: 6px 8px;
}

QTableWidget::item:selected {
    background-color: #1a2942;
    color: #ffffff;
}

QHeaderView::section {
    background-color: #121721;
    color: #8490a3;
    font-weight: 600;
    font-size: 11px;
    border: none;
    border-bottom: 1px solid #212938;
    border-right: 1px solid #181e29;
    padding: 7px 8px;
}

QTabWidget::pane {
    border: 1px solid #1e2532;
    border-radius: 6px;
    background-color: #12161e;
    top: -1px;
}

QTabBar::tab {
    background-color: #0d1016;
    color: #8490a3;
    border: 1px solid #1e2532;
    border-bottom: none;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
    padding: 8px 15px;
    margin-right: 4px;
    font-size: 12px;
    font-weight: 600;
}

QTabBar::tab:selected {
    background-color: #161c27;
    color: #f8fafc;
    border-color: #2c374b;
    border-top: 2px solid #3b82f6;
}

QProgressBar {
    background-color: #090b10;
    border: 1px solid #1e2532;
    border-radius: 4px;
    text-align: center;
    height: 14px;
    font-size: 10.5px;
    color: #dce2ec;
}

QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 3px;
}

QScrollBar:vertical {
    background: #0b0d11;
    width: 8px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #232b3a;
    min-height: 24px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover {
    background: #323d52;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""
