"""Background QThread worker utilities so scanning and OCR never block the UI thread."""

from __future__ import annotations

import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot


class BackgroundTaskWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn()
            self.finished.emit(result)
        except Exception as exc:
            tb = traceback.format_exc(limit=4)
            self.failed.emit(f"{exc}\n{tb}")


class _TaskCallbackDispatcher(QObject):
    def __init__(
        self,
        thread: QThread,
        on_success: Callable[[Any], None],
        on_error: Callable[[str], None] | None,
    ) -> None:
        super().__init__()
        self._thread = thread
        self._on_success = on_success
        self._on_error = on_error

    @Slot(object)
    def handle_success(self, result: Any) -> None:
        try:
            self._on_success(result)
        finally:
            self._thread.quit()

    @Slot(str)
    def handle_error(self, error: str) -> None:
        try:
            if self._on_error:
                self._on_error(error)
        finally:
            self._thread.quit()


class TaskRunner:
    """Keeps active QThread references alive until completion and delivers results on Qt main thread."""

    def __init__(self) -> None:
        self._active: list[tuple[QThread, BackgroundTaskWorker, _TaskCallbackDispatcher]] = []

    def run(
        self,
        fn: Callable[[], Any],
        on_success: Callable[[Any], None],
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        thread = QThread()
        worker = BackgroundTaskWorker(fn)
        dispatcher = _TaskCallbackDispatcher(thread, on_success, on_error)
        worker.moveToThread(thread)

        pair = (thread, worker, dispatcher)
        self._active.append(pair)

        def _cleanup() -> None:
            if pair in self._active:
                self._active.remove(pair)
            worker.deleteLater()
            thread.deleteLater()

        thread.started.connect(worker.run)
        worker.finished.connect(dispatcher.handle_success, Qt.ConnectionType.QueuedConnection)
        worker.failed.connect(dispatcher.handle_error, Qt.ConnectionType.QueuedConnection)
        thread.finished.connect(_cleanup)
        thread.start()
