import unittest

from blacklight.core.service_change_analysis import (
    ServiceChangeCategory,
    analyze_service_change,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.service import (
    ServiceComparison,
    ServiceSnapshot,
)


def _service(
    name="ExampleService",
    *,
    state="Running",
    start_mode="Auto",
    path_name=r"C:\Example\service.exe",
):
    return ServiceSnapshot(
        service_name=name,
        display_name=name,
        state=state,
        start_mode=start_mode,
        path_name=path_name,
        start_name="LocalSystem",
        service_type="Own Process",
    )


def _comparison(
    status,
    *,
    baseline=None,
    current=None,
    changed_fields=(),
):
    service = current or baseline

    return ServiceComparison(
        status=status,
        service_name=service.service_name,
        baseline=baseline,
        current=current,
        changed_fields=changed_fields,
    )


class ServiceChangeAnalysisTests(unittest.TestCase):
    def test_unchanged_service_is_unchanged(self):
        service = _service()

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.UNCHANGED,
                baseline=service,
                current=service,
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_added_service_is_configuration_relevant(self):
        service = _service()

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.ADDED,
                current=service,
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.ADDED,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_removed_service_is_configuration_relevant(self):
        service = _service()

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.REMOVED,
                baseline=service,
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.REMOVED,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_state_change_is_runtime_only(self):
        baseline = _service(
            state="Stopped"
        )
        current = _service(
            state="Running"
        )

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=("state",),
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_start_mode_change_is_configuration(self):
        baseline = _service(
            start_mode="Manual"
        )
        current = _service(
            start_mode="Auto"
        )

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=("start_mode",),
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_path_change_is_configuration(self):
        baseline = _service(
            path_name=r"C:\Old\service.exe"
        )
        current = _service(
            path_name=r"C:\New\service.exe"
        )

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=("path_name",),
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.CONFIGURATION,
        )

    def test_mixed_state_and_configuration_change_preserves_both(self):
        baseline = _service(
            state="Stopped",
            start_mode="Manual",
        )
        current = _service(
            state="Running",
            start_mode="Auto",
        )

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=(
                    "state",
                    "start_mode",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_numeric_service_type_change_is_configuration(
        self,
    ):
        baseline = _service()
        current = _service()

        result = analyze_service_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=(
                    "service_type_value",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ServiceChangeCategory.CONFIGURATION,
        )
        self.assertFalse(
            result.runtime_changed
        )
        self.assertTrue(
            result.configuration_changed
        )


if __name__ == "__main__":
    unittest.main()
