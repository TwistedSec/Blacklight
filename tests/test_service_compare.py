import unittest

from blacklight.core.service_compare import (
    compare_service,
    compare_service_sets,
    get_service_changes,
    summarize_service_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.service import ServiceSnapshot


def _service(
    name="ExampleService",
    *,
    state="Running",
    start_mode="Auto",
    path_name=r"C:\Example\service.exe",
    start_name="LocalSystem",
    process_id=100,
):
    return ServiceSnapshot(
        service_name=name,
        display_name=name,
        state=state,
        start_mode=start_mode,
        path_name=path_name,
        start_name=start_name,
        service_type="Own Process",
        process_id=process_id,
    )


class ServiceComparisonTests(unittest.TestCase):
    def test_identical_service_is_unchanged(self):
        service = _service()

        result = compare_service(
            service,
            service,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_process_id_change_is_ignored(self):
        baseline = _service(
            process_id=100
        )
        current = _service(
            process_id=9000
        )

        result = compare_service(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_state_change_is_preserved(self):
        baseline = _service(
            state="Stopped"
        )
        current = _service(
            state="Running"
        )

        result = compare_service(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("state",),
        )

    def test_start_mode_and_path_changes_are_preserved(self):
        baseline = _service(
            start_mode="Manual",
            path_name=r"C:\Old\service.exe",
        )
        current = _service(
            start_mode="Auto",
            path_name=r"C:\New\service.exe",
        )

        result = compare_service(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            (
                "start_mode",
                "path_name",
            ),
        )

    def test_added_service_is_detected(self):
        current = _service()

        results = compare_service_sets(
            (),
            (current,),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_service_is_detected(self):
        baseline = _service()

        results = compare_service_sets(
            (baseline,),
            (),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_duplicate_service_name_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate service identity",
        ):
            compare_service_sets(
                (
                    _service(
                        "Example",
                        process_id=100,
                    ),
                    _service(
                        "Example",
                        process_id=200,
                    ),
                ),
                (),
            )

    def test_summary_counts_service_changes(self):
        stable = _service("Stable")
        removed = _service("Removed")
        added = _service("Added")

        modified_before = _service(
            "Modified",
            start_mode="Manual",
        )
        modified_after = _service(
            "Modified",
            start_mode="Auto",
        )

        comparisons = compare_service_sets(
            (
                stable,
                removed,
                modified_before,
            ),
            (
                stable,
                added,
                modified_after,
            ),
        )

        summary = summarize_service_comparisons(
            comparisons
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 1)
        self.assertEqual(summary.total_changes, 3)

    def test_change_filter_hides_unchanged_services(self):
        stable = _service("Stable")
        added = _service("Added")

        comparisons = compare_service_sets(
            (stable,),
            (
                stable,
                added,
            ),
        )

        changes = get_service_changes(
            comparisons
        )

        self.assertEqual(len(changes), 1)
        self.assertEqual(
            changes[0].service_name,
            "Added",
        )

    def test_new_numeric_type_evidence_is_not_change(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Example\service.exe",
            service_type="Unknown",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Example\service.exe",
            service_type="Unknown",
            service_type_value=224,
        )

        result = compare_service(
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

    def test_known_numeric_type_change_is_preserved(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Example\service.exe",
            service_type="Unknown",
            service_type_value=224,
        )

        current = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Example\service.exe",
            service_type="Unknown",
            service_type_value=240,
        )

        result = compare_service(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("service_type_value",),
        )

    def test_per_user_regeneration_is_one_comparison(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleUserSvc_79c4b",
            display_name="Example User Service_79c4b",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Windows\service.exe",
            service_type="Unknown",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="ExampleUserSvc_aadd2",
            display_name="Example User Service_aadd2",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Windows\service.exe",
            service_type="Unknown",
            service_type_value=224,
        )

        results = compare_service_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            results[0].service_name,
            "ExampleUserSvc_aadd2",
        )
        self.assertEqual(
            results[0].baseline.service_name,
            "ExampleUserSvc_79c4b",
        )
        self.assertEqual(
            results[0].current.service_name,
            "ExampleUserSvc_aadd2",
        )

    def test_per_user_regeneration_preserves_config_change(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleUserSvc_79c4b",
            display_name="Example User Service_79c4b",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Windows\service.exe",
            service_type="Unknown",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="ExampleUserSvc_aadd2",
            display_name="Example User Service_aadd2",
            state="Stopped",
            start_mode="Auto",
            path_name=r"C:\Windows\service.exe",
            service_type="Unknown",
            service_type_value=224,
        )

        results = compare_service_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            results[0].changed_fields,
            ("start_mode",),
        )

    def test_unproven_suffix_services_remain_literal(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="VendorService_79c4b",
            display_name="Vendor Service",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="VendorService_aadd2",
            display_name="Vendor Service",
            service_type_value=None,
        )

        results = compare_service_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(len(results), 2)
        self.assertEqual(
            {
                item.status
                for item in results
            },
            {
                ComparisonStatus.ADDED,
                ComparisonStatus.REMOVED,
            },
        )

    def test_explicit_non_per_user_service_not_normalized(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleSvc_79c4b",
            display_name="Example",
            service_type_value=16,
        )

        current = ServiceSnapshot(
            service_name="ExampleSvc_aadd2",
            display_name="Example",
            service_type_value=224,
        )

        results = compare_service_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(len(results), 2)
        self.assertEqual(
            {
                item.status
                for item in results
            },
            {
                ComparisonStatus.ADDED,
                ComparisonStatus.REMOVED,
            },
        )

    def test_ambiguous_per_user_instances_are_not_guessed(
        self,
    ):
        baseline_one = ServiceSnapshot(
            service_name="ExampleUserSvc_11111",
            display_name="Example User Service_11111",
            service_type_value=None,
        )

        baseline_two = ServiceSnapshot(
            service_name="ExampleUserSvc_22222",
            display_name="Example User Service_22222",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="ExampleUserSvc_33333",
            display_name="Example User Service_33333",
            service_type_value=224,
        )

        results = compare_service_sets(
            (
                baseline_one,
                baseline_two,
            ),
            (current,),
        )

        self.assertEqual(len(results), 3)

        summary = summarize_service_comparisons(
            results
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 2)
        self.assertEqual(summary.modified, 0)
        self.assertEqual(summary.unchanged, 0)

    def test_regenerated_per_user_display_name_churn_ignored(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="AarSvc_79c4b",
            display_name="AarSvc_79c4b",
            state="Stopped",
            start_mode="Manual",
            path_name=(
                r"C:\Windows\System32\svchost.exe"
            ),
            service_type="Unknown",
            service_type_value=None,
        )

        current = ServiceSnapshot(
            service_name="AarSvc_aadd2",
            display_name=(
                "Agent Activation Runtime_aadd2"
            ),
            state="Stopped",
            start_mode="Manual",
            path_name=(
                r"C:\Windows\System32\svchost.exe"
            ),
            service_type="Unknown",
            service_type_value=224,
        )

        results = compare_service_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            results[0].changed_fields,
            (),
        )

        self.assertEqual(
            results[0].baseline.display_name,
            "AarSvc_79c4b",
        )
        self.assertEqual(
            results[0].current.display_name,
            "Agent Activation Runtime_aadd2",
        )

    def test_ordinary_display_name_change_preserved(
        self,
    ):
        baseline = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Old Display Name",
        )

        current = ServiceSnapshot(
            service_name="ExampleService",
            display_name="New Display Name",
        )

        result = compare_service(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("display_name",),
        )


if __name__ == "__main__":
    unittest.main()
