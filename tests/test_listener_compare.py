import unittest

from blacklight.core.listener_compare import (
    compare_listener,
    compare_listener_sets,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


def _listener(
    *,
    address="0.0.0.0",
    port=8080,
    pid=100,
    process_name="app.exe",
    process_path=r"C:\App\app.exe",
):
    return ListenerSnapshot(
        local_address=address,
        local_port=port,
        exposure=ListenerExposure.ALL_INTERFACES,
        process_id=pid,
        process_name=process_name,
        process_path=process_path,
    )


class ListenerComparisonTests(unittest.TestCase):
    def test_identical_listener_is_unchanged(self):
        listener = _listener()

        result = compare_listener(
            listener,
            listener,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_pid_change_alone_is_ignored(self):
        baseline = _listener(pid=100)
        current = _listener(pid=900)

        result = compare_listener(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_process_path_change_is_modified(self):
        baseline = _listener(
            process_path=r"C:\Old\app.exe"
        )
        current = _listener(
            process_path=r"C:\New\app.exe"
        )

        result = compare_listener(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("process_path",),
        )

    def test_different_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            compare_listener(
                _listener(port=8080),
                _listener(port=8443),
            )

    def test_added_listener_is_detected(self):
        current = _listener()

        results = compare_listener_sets(
            (),
            (current,),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_listener_is_detected(self):
        baseline = _listener()

        results = compare_listener_sets(
            (baseline,),
            (),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_multiple_endpoints_are_preserved(self):
        first = _listener(port=80)
        second = _listener(port=443)

        results = compare_listener_sets(
            (first, second),
            (first, second),
        )

        self.assertEqual(len(results), 2)
        self.assertTrue(
            all(
                result.status
                == ComparisonStatus.UNCHANGED
                for result in results
            )
        )

    def test_duplicate_endpoint_is_rejected(self):
        first = _listener(
            pid=100
        )
        second = _listener(
            pid=200
        )

        with self.assertRaisesRegex(
            ValueError,
            "Duplicate TCP listener identity",
        ):
            compare_listener_sets(
                (
                    first,
                    second,
                ),
                (),
            )

    def test_process_path_case_only_change_is_ignored(
        self,
    ):
        baseline = _listener(
            process_path=(
                r"C:\WINDOWS\system32\svchost.exe"
            )
        )

        current = _listener(
            process_path=(
                r"C:\WINDOWS\System32\svchost.exe"
            )
        )

        result = compare_listener(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_real_process_path_change_still_detected(
        self,
    ):
        baseline = _listener(
            process_path=r"C:\Old\app.exe"
        )

        current = _listener(
            process_path=r"C:\New\app.exe"
        )

        result = compare_listener(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("process_path",),
        )


if __name__ == "__main__":
    unittest.main()
