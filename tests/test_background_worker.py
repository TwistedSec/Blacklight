import unittest

from blacklight.ui.background_worker import (
    BackgroundWorker,
)


class BackgroundWorkerTests(unittest.TestCase):
    def test_run_emits_result_from_operation(
        self,
    ):
        expected = object()

        worker = BackgroundWorker(
            lambda: expected
        )

        results = []
        worker.succeeded.connect(
            results.append
        )

        worker.run()

        self.assertEqual(
            results,
            [expected],
        )

    def test_progress_signal_relays_progress_value(
        self,
    ):
        worker = BackgroundWorker(
            lambda: None
        )

        progress_updates = []
        worker.progress.connect(
            progress_updates.append
        )

        expected = object()

        worker.progress.emit(
            expected
        )

        self.assertEqual(
            progress_updates,
            [expected],
        )


    def test_run_emits_failure_when_operation_raises(
        self,
    ):
        def fail():
            raise RuntimeError(
                "collection failed"
            )

        worker = BackgroundWorker(
            fail
        )

        failures = []
        worker.failed.connect(
            failures.append
        )

        worker.run()

        self.assertEqual(
            len(failures),
            1,
        )
        self.assertIsInstance(
            failures[0],
            RuntimeError,
        )
        self.assertEqual(
            str(failures[0]),
            "collection failed",
        )


if __name__ == "__main__":
    unittest.main()
