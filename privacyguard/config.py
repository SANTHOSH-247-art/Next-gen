"""Configuration and application directory management for PrivacyGuard AI."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


def get_default_appdata_dir() -> Path:
    """Return the local application data directory for PrivacyGuard AI."""
    override = os.environ.get("PRIVACYGUARD_DATA_DIR")
    if override:
        base = Path(override)
    else:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            base = Path(local_app_data) / "PrivacyGuardAI"
        else:
            base = Path.home() / ".privacyguard_ai"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_default_downloads_dir() -> Path:
    """Return the user's Downloads folder if it exists, else home."""
    downloads = Path.home() / "Downloads"
    return downloads if downloads.exists() else Path.home()


def get_default_monitored_folders() -> List[str]:
    """Return default monitored folders (Downloads + Windows Pictures/Screenshots if present)."""
    folders = [str(get_default_downloads_dir())]
    screenshots = Path.home() / "Pictures" / "Screenshots"
    if screenshots.exists() and screenshots.is_dir() and str(screenshots) not in folders:
        folders.append(str(screenshots))
    return folders


@dataclass
class AppConfig:
    """Runtime configuration for PrivacyGuard AI."""

    data_dir: Path = field(default_factory=get_default_appdata_dir)
    bridge_host: str = "127.0.0.1"
    bridge_port: int = 18765
    demo_host: str = "127.0.0.1"
    demo_port: int = 18766
    max_request_bytes: int = 15 * 1024 * 1024  # 15 MB limit for local bridge
    max_file_scan_bytes: int = 25 * 1024 * 1024  # 25 MB safety limit for file scanner
    scan_timeout_seconds: float = 25.0  # Fail-closed scanner timeout for bridge/gateway requests
    quarantine_threshold_score: int = 25  # Risk score >= 25 triggers quarantine on watched folders
    monitored_folders: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.sanitized_output_dir.mkdir(parents=True, exist_ok=True)
        self.demo_workspace_dir.mkdir(parents=True, exist_ok=True)
        if not self.monitored_folders:
            self.monitored_folders = get_default_monitored_folders()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "privacyguard.sqlite3"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine_vault"

    @property
    def sanitized_output_dir(self) -> Path:
        return self.data_dir / "sanitized_exports"

    @property
    def demo_workspace_dir(self) -> Path:
        return self.data_dir / "demo_environment"

    @property
    def master_key_path(self) -> Path:
        return self.data_dir / "vault_key.dpapi"

    @property
    def bridge_token_path(self) -> Path:
        return self.data_dir / "bridge_auth.token"

    def get_or_create_bridge_token(self) -> str:
        """Load or generate the local authentication token for browser bridge requests."""
        if self.bridge_token_path.exists():
            token = self.bridge_token_path.read_text(encoding="utf-8").strip()
            if len(token) >= 32:
                return token
        token = secrets.token_urlsafe(32)
        self.bridge_token_path.write_text(token, encoding="utf-8")
        return token

    def rotate_bridge_token(self) -> str:
        """Generate and persist a fresh local bridge token."""
        token = secrets.token_urlsafe(32)
        self.bridge_token_path.write_text(token, encoding="utf-8")
        return token
