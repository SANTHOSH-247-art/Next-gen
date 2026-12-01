"""Entry point for PrivacyGuard AI — Your device's local privacy firewall."""

from __future__ import annotations

import argparse
import os
import sys

os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from privacyguard import __app_name__, __version__
from privacyguard.app_core import PrivacyGuardCore
from privacyguard.ui.main_window import PrivacyGuardMainWindow


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{__app_name__} v{__version__}")
    parser.add_argument(
        "--smoke-ui",
        action="store_true",
        help="Launch desktop UI, cycle through all 12 screens to verify rendering & live services, and exit cleanly.",
    )
    parser.add_argument(
        "--no-servers",
        action="store_true",
        help="Start desktop UI without binding localhost HTTP ports (useful in restricted sandboxes).",
    )
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)

    core = PrivacyGuardCore()
    window = PrivacyGuardMainWindow(core=core, start_servers=not args.no_servers)
    window.show()

    if args.smoke_ui:
        def _verify_all_screens() -> None:
            for idx in range(12):
                window.switch_screen(idx)
                app.processEvents()
            window.switch_screen(0)
            app.processEvents()
            window.close()

        QTimer.singleShot(400, _verify_all_screens)

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
