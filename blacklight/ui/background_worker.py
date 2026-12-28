from collections.abc import Callable

from PySide6.QtCore import (
    QObject,
    Signal,
    Slot,
)


class BackgroundWorker(QObject):
    """Runs a callable and reports its result through Qt signals."""

    succeeded = Signal(object)
    failed = Signal(object)
    progress = Signal(object)
    finished = Signal()

    def __init__(
        self,
        operation: Callable[[], object],
    ):
        super().__init__()

        self._operation = operation

    @Slot()
    def run(self) -> None:
        try:
            result = self._operation()
        except Exception as exc:
            self.failed.emit(exc)
        else:
            self.succeeded.emit(result)
        finally:
            self.finished.emit()
