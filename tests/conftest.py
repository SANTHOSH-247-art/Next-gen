"""Shared pytest fixtures using isolated temporary directories and synthetic test data only."""

from __future__ import annotations

from pathlib import Path
import pytest

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.config import AppConfig


@pytest.fixture(scope="session")
def shared_engine_core(tmp_path_factory: pytest.TempPathFactory) -> PrivacyGuardCore:
    """Session-scoped core to avoid reloading spaCy/RapidOCR models on every single test."""
    base = tmp_path_factory.mktemp("pg_session")
    cfg = AppConfig(data_dir=base)
    core = PrivacyGuardCore(config=cfg)
    yield core
    core.shutdown()


@pytest.fixture()
def isolated_core(tmp_path: Path, shared_engine_core: PrivacyGuardCore) -> PrivacyGuardCore:
    """Fresh per-test SQLite DB & DPAPI Quarantine Vault reusing loaded ML models for speed."""
    data_dir = tmp_path / "pg_appdata"
    dl_dir = tmp_path / "monitored_downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)
    cfg = AppConfig(data_dir=data_dir, monitored_folders=[str(dl_dir)])
    core = PrivacyGuardCore(
        config=cfg,
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    yield core
    core.shutdown()
