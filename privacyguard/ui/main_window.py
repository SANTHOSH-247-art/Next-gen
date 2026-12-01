"""Main PySide6 window uniting all 12 PrivacyGuard AI screens and live background services."""

from __future__ import annotations

from typing import Dict, List

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from privacyguard import __app_name__, __tagline__, __version__
from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import create_demo_portal_app
from privacyguard.bridge.server import BackgroundUvicornServer, create_bridge_app
from privacyguard.protection.clipboard_monitor import ClipboardStatus
from privacyguard.ui.screens_primary import (
    BrowserAgentFirewallScreen,
    BrowserProtectionScreen,
    ClipboardProtectionScreen,
    DashboardScreen,
    FileScannerScreen,
    QuarantineScreen,
)
from privacyguard.ui.screens_secondary import (
    AboutScreen,
    AuditLogsScreen,
    CustomRulesScreen,
    SettingsScreen,
    SystemStatusScreen,
    TeachPrivacyGuardScreen,
)
from privacyguard.ui.theme import APP_STYLESHEET
from privacyguard.ui.workers import TaskRunner


class _EventRelay(QObject):
    watcherEvent = Signal(dict)
    clipboardWarning = Signal(object)


class PrivacyGuardMainWindow(QMainWindow):
    """Main desktop shell for PrivacyGuard AI."""

    def __init__(self, core: PrivacyGuardCore, start_servers: bool = True) -> None:
        super().__init__()
        self.core = core
        self.runner = TaskRunner()
        self.relay = _EventRelay()

        # Connect background thread callbacks via thread-safe Qt signals
        self.core.watcher.on_event_callback = lambda payload: self.relay.watcherEvent.emit(payload)
        self.core.clipboard.on_warning_callback = lambda st: self.relay.clipboardWarning.emit(st)
        self.relay.watcherEvent.connect(self._on_watcher_event)
        self.relay.clipboardWarning.connect(self._on_clipboard_warning)

        self.setWindowTitle(f"{__app_name__} — {__tagline__}")
        self.resize(1340, 840)
        self.setMinimumSize(1080, 700)
        self.setStyleSheet(APP_STYLESHEET)

        self._bridge_srv: BackgroundUvicornServer | None = None
        self._demo_srv: BackgroundUvicornServer | None = None

        self._nav_buttons: List[QPushButton] = []
        self._screens: List[QWidget] = []
        self._build_shell()

        if start_servers:
            self._start_local_services()

        self.refresh_active_and_dashboard()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(2500)
        self._poll_timer.timeout.connect(self._periodic_refresh)
        self._poll_timer.start()

    def _start_local_services(self) -> None:
        bridge_app = create_bridge_app(self.core)
        self._bridge_srv = BackgroundUvicornServer(
            bridge_app, host=self.core.config.bridge_host, port=self.core.config.bridge_port
        )
        b_ok = self._bridge_srv.start()
        self.core.set_bridge_running(b_ok)

        demo_app = create_demo_portal_app(self.core)
        self._demo_srv = BackgroundUvicornServer(
            demo_app, host=self.core.config.demo_host, port=self.core.config.demo_port
        )
        d_ok = self._demo_srv.start()
        self.core.set_demo_server_running(d_ok)

        self.core.start_background_monitors()

    def _build_shell(self) -> None:
        container = QWidget()
        container.setObjectName("RootContainer")
        root_h = QHBoxLayout(container)
        root_h.setContentsMargins(0, 0, 0, 0)
        root_h.setSpacing(0)

        # Left Navigation Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(245)
        sb_v = QVBoxLayout(sidebar)
        sb_v.setContentsMargins(14, 18, 14, 16)
        sb_v.setSpacing(4)

        brand_title = QLabel(__app_name__)
        brand_title.setStyleSheet("font-size:16px; font-weight:700; color:#f8fafc; letter-spacing:-0.2px;")
        brand_tag = QLabel(__tagline__)
        brand_tag.setStyleSheet("font-size:11.5px; color:#7c8798; margin-bottom:6px;")
        offline_pill = QLabel("ON-DEVICE  ·  ZERO CLOUD")
        offline_pill.setStyleSheet(
            "background-color:rgba(34,197,94,0.10); color:#4ade80; border:1px solid rgba(34,197,94,0.32); "
            "border-radius:4px; padding:4px 8px; font-family:'Cascadia Mono','Consolas',monospace; "
            "font-size:10px; font-weight:600; margin-bottom:12px;"
        )

        sb_v.addWidget(brand_title)
        sb_v.addWidget(brand_tag)
        sb_v.addWidget(offline_pill)

        self.stack = QStackedWidget()

        # Instantiate all 12 required screens
        self.scr_dashboard = DashboardScreen(self.core, self.runner, self.refresh_active_and_dashboard)
        self.scr_scanner = FileScannerScreen(self.core, self.runner, self.refresh_active_and_dashboard)
        self.scr_quarantine = QuarantineScreen(self.core, self.runner, self.refresh_active_and_dashboard)
        self.scr_clipboard = ClipboardProtectionScreen(self.core, self.refresh_active_and_dashboard)
        self.scr_browser = BrowserProtectionScreen(self.core)
        self.scr_agent = BrowserAgentFirewallScreen(self.core, self.runner, self.refresh_active_and_dashboard)
        self.scr_teach = TeachPrivacyGuardScreen(self.core, self.runner, self.refresh_active_and_dashboard)
        self.scr_rules = CustomRulesScreen(self.core, self.refresh_active_and_dashboard)
        self.scr_audit = AuditLogsScreen(self.core)
        self.scr_settings = SettingsScreen(self.core, self.refresh_active_and_dashboard)
        self.scr_status = SystemStatusScreen(self.core)
        self.scr_about = AboutScreen()

        nav_items = [
            ("Dashboard", self.scr_dashboard),
            ("File Scanner", self.scr_scanner),
            ("Quarantine", self.scr_quarantine),
            ("Clipboard Protection", self.scr_clipboard),
            ("Browser Protection", self.scr_browser),
            ("Browser-Agent Firewall", self.scr_agent),
            ("Teach PrivacyGuard", self.scr_teach),
            ("Custom Sensitivity Rules", self.scr_rules),
            ("Audit Logs", self.scr_audit),
            ("Settings", self.scr_settings),
            ("System/Protection Status", self.scr_status),
            ("About", self.scr_about),
        ]

        for idx, (label, widget) in enumerate(nav_items):
            btn = QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setProperty("active", "true" if idx == 0 else "false")
            btn.clicked.connect(lambda _chk=False, i=idx: self.switch_screen(i))
            sb_v.addWidget(btn)
            self._nav_buttons.append(btn)
            self._screens.append(widget)
            self.stack.addWidget(widget)

        sb_v.addStretch()
        ver_lbl = QLabel(f"v{__version__} • Local SQLite + DPAPI")
        ver_lbl.setStyleSheet("font-size:11px; color:#526380;")
        sb_v.addWidget(ver_lbl)

        root_h.addWidget(sidebar)
        root_h.addWidget(self.stack, 1)
        self.setCentralWidget(container)

        status_bar = QStatusBar()
        status_bar.setStyleSheet("background-color:#0d1424; color:#94a6c6; border-top:1px solid #1d2b47;")
        self.setStatusBar(status_bar)
        status_bar.showMessage(
            f"PrivacyGuard AI Ready • Local Bridge: 127.0.0.1:{self.core.config.bridge_port} • "
            f"Demo Portal: http://127.0.0.1:{self.core.config.demo_port}"
        )

    def switch_screen(self, index: int) -> None:
        if not (0 <= index < len(self._screens)):
            return
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", "true" if i == index else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        target = self._screens[index]
        if hasattr(target, "refresh_data"):
            target.refresh_data()

    def refresh_active_and_dashboard(self) -> None:
        self.scr_dashboard.refresh_data()
        cur = self.stack.currentWidget()
        if cur is not self.scr_dashboard and hasattr(cur, "refresh_data"):
            cur.refresh_data()

    def _periodic_refresh(self) -> None:
        cur = self.stack.currentWidget()
        if cur in (
            self.scr_dashboard,
            self.scr_clipboard,
            self.scr_browser,
            self.scr_status,
        ) and hasattr(cur, "refresh_data"):
            cur.refresh_data()

    def _on_watcher_event(self, payload: Dict[str, object]) -> None:
        status = payload.get("status")
        fname = payload.get("file", "")
        if status == "quarantined":
            self.statusBar().showMessage(
                f"ALERT: Sensitive file '{fname}' detected and moved to Encrypted Quarantine Vault "
                f"(Risk {payload.get('risk_score')}/100).",
                10000,
            )
        self.refresh_active_and_dashboard()

    def _on_clipboard_warning(self, st: ClipboardStatus) -> None:
        cats = ", ".join(st.detected_categories)
        self.statusBar().showMessage(
            f"CLIPBOARD WARNING: Sensitive data copied [{cats}] • Risk {st.risk_score}/100. "
            "Open Clipboard Protection to scrub.",
            10000,
        )
        self.refresh_active_and_dashboard()

    def shutdown_services(self) -> None:
        self._poll_timer.stop()
        if self._demo_srv:
            self._demo_srv.stop()
        if self._bridge_srv:
            self._bridge_srv.stop()
        self.core.shutdown()

    def closeEvent(self, event: QCloseEvent) -> None:
        self.shutdown_services()
        super().closeEvent(event)
