import unittest

from blacklight.core.wmi_subscription_scan_analysis import (
    analyze_wmi_subscription_scan_change,
    get_wmi_subscription_scan_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at="2026-09-29T21:00:00-04:00",
        completed_at="2026-09-29T21:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _filter(
    query="SELECT * FROM Example",
):
    return WmiEventFilterSnapshot(
        subscription_namespace=r"root\subscription",
        name="Example Filter",
        event_namespace=r"root\cimv2",
        query_language="WQL",
        query=query,
    )


def _consumer():
    return WmiEventConsumerSnapshot(
        subscription_namespace=r"root\subscription",
        consumer_class="CommandLineEventConsumer",
        name="Example Consumer",
    )


def _binding():
    return WmiEventBindingSnapshot(
        subscription_namespace=r"root\subscription",
        filter_reference="Example Filter",
        consumer_reference="Example Consumer",
    )


def _scan(
    scan_id,
    *,
    filters=(),
    consumers=(),
    bindings=(),
    machine_id="bl-machine-test",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        wmi_event_filters=filters,
        wmi_event_consumers=consumers,
        wmi_event_bindings=bindings,
    )


class WmiSubscriptionScanAnalysisTests(
    unittest.TestCase
):
    def test_stable_subscription_is_unchanged(self):
        event_filter = _filter()
        consumer = _consumer()
        binding = _binding()

        analysis = analyze_wmi_subscription_scan_change(
            _scan(
                "baseline",
                filters=(event_filter,),
                consumers=(consumer,),
                bindings=(binding,),
            ),
            _scan(
                "current",
                filters=(event_filter,),
                consumers=(consumer,),
                bindings=(binding,),
            ),
        )

        self.assertEqual(
            analysis.filters[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            analysis.consumers[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            analysis.bindings[0].status,
            ComparisonStatus.UNCHANGED,
        )

    def test_filter_change_is_detected(self):
        analysis = analyze_wmi_subscription_scan_change(
            _scan(
                "baseline",
                filters=(
                    _filter(
                        query="SELECT * FROM Old"
                    ),
                ),
            ),
            _scan(
                "current",
                filters=(
                    _filter(
                        query="SELECT * FROM New"
                    ),
                ),
            ),
        )

        self.assertEqual(
            analysis.filters[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            analysis.filters[0].changed_fields,
            ("query",),
        )

    def test_added_subscription_evidence_detected(self):
        analysis = analyze_wmi_subscription_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                filters=(_filter(),),
                consumers=(_consumer(),),
                bindings=(_binding(),),
            ),
        )

        self.assertEqual(
            analysis.filters[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            analysis.consumers[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            analysis.bindings[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_subscription_evidence_detected(self):
        analysis = analyze_wmi_subscription_scan_change(
            _scan(
                "baseline",
                filters=(_filter(),),
                consumers=(_consumer(),),
                bindings=(_binding(),),
            ),
            _scan("current"),
        )

        self.assertEqual(
            analysis.filters[0].status,
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            analysis.consumers[0].status,
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            analysis.bindings[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_change_filter_hides_unchanged(self):
        stable_filter = _filter()

        analysis = analyze_wmi_subscription_scan_change(
            _scan(
                "baseline",
                filters=(stable_filter,),
            ),
            _scan(
                "current",
                filters=(stable_filter,),
                consumers=(_consumer(),),
            ),
        )

        changes = get_wmi_subscription_scan_changes(
            analysis
        )

        self.assertEqual(
            changes.filters,
            (),
        )
        self.assertEqual(
            len(changes.consumers),
            1,
        )
        self.assertEqual(
            changes.consumers[0].status,
            ComparisonStatus.ADDED,
        )

    def test_different_machine_ids_are_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_wmi_subscription_scan_change(
                _scan(
                    "baseline",
                    machine_id="machine-one",
                ),
                _scan(
                    "current",
                    machine_id="machine-two",
                ),
            )


if __name__ == "__main__":
    unittest.main()
