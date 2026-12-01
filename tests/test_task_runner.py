from __future__ import annotations

from PySide6.QtCore import QCoreApplication, QEventLoop, QThread, QTimer

from privacyguard.ui.workers import TaskRunner


def test_task_runner_delivers_callbacks_on_calling_thread() -> None:
    app = QCoreApplication.instance() or QCoreApplication([])
    runner = TaskRunner()
    loop = QEventLoop()
    timeout = QTimer()
    timeout.setSingleShot(True)
    timeout.timeout.connect(loop.quit)
    callback_result: dict[str, object] = {}

    def on_success(result: object) -> None:
        callback_result["result"] = result
        callback_result["on_gui_thread"] = QThread.currentThread() == app.thread()
        loop.quit()

    runner.run(lambda: "complete", on_success)
    timeout.start(5000)
    loop.exec()
    timeout.stop()

    assert callback_result == {"result": "complete", "on_gui_thread": True}
