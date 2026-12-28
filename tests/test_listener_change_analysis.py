import unittest

from blacklight.core.listener_change_analysis import (
    ListenerChangeCategory,
    analyze_listener_change,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.network import (
    ListenerComparison,
    ListenerExposure,
    ListenerSnapshot,
)


def _listener(
    *,
    exposure=ListenerExposure.ALL_INTERFACES,
):
    return ListenerSnapshot(
        local_address="0.0.0.0",
        local_port=8080,
        exposure=exposure,
        process_name="app.exe",
        process_path=r"C:\App\app.exe",
        process_user_sid="S-1-5-18",
        services=("ExampleService",),
        profiles=("Private",),
        interfaces=("Ethernet",),
    )


def _comparison(
    status,
    *,
    baseline=None,
    current=None,
    changed_fields=(),
):
    item = current or baseline

    return ListenerComparison(
        status=status,
        local_address=item.local_address,
        local_port=item.local_port,
        baseline=baseline,
        current=current,
        changed_fields=changed_fields,
    )


class ListenerChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_listener(self):
        listener = _listener()

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.UNCHANGED,
                baseline=listener,
                current=listener,
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.UNCHANGED,
        )

    def test_added_listener(self):
        listener = _listener()

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.ADDED,
                current=listener,
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.ADDED,
        )

    def test_removed_listener(self):
        listener = _listener()

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.REMOVED,
                baseline=listener,
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.REMOVED,
        )

    def test_exposure_change_has_priority(self):
        baseline = _listener(
            exposure=ListenerExposure.LOOPBACK_ONLY
        )
        current = _listener(
            exposure=ListenerExposure.ALL_INTERFACES
        )

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=(
                    "exposure",
                    "process_name",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.EXPOSURE,
        )
        self.assertTrue(
            result.exposure_changed
        )
        self.assertTrue(
            result.ownership_changed
        )

    def test_ownership_change(self):
        listener = _listener()

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=listener,
                current=listener,
                changed_fields=(
                    "process_user_sid",
                    "services",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.OWNERSHIP,
        )
        self.assertTrue(
            result.ownership_changed
        )

    def test_context_change(self):
        listener = _listener()

        result = analyze_listener_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=listener,
                current=listener,
                changed_fields=(
                    "profiles",
                    "interfaces",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ListenerChangeCategory.CONTEXT,
        )
        self.assertTrue(
            result.context_changed
        )

    def test_unknown_modified_field_rejected(self):
        listener = _listener()

        with self.assertRaisesRegex(
            ValueError,
            "no recognized changed fields",
        ):
            analyze_listener_change(
                _comparison(
                    ComparisonStatus.MODIFIED,
                    baseline=listener,
                    current=listener,
                    changed_fields=(
                        "mystery_field",
                    ),
                )
            )


if __name__ == "__main__":
    unittest.main()
