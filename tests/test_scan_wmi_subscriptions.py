import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


def _metadata():
    return ScanMetadata(
        scan_id="wmi-scan-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-29T21:00:00-04:00",
        completed_at="2026-09-29T21:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanWmiSubscriptionTests(unittest.TestCase):
    def test_wmi_evidence_defaults_empty(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.wmi_event_filters,
            (),
        )
        self.assertEqual(
            scan.wmi_event_consumers,
            (),
        )
        self.assertEqual(
            scan.wmi_event_bindings,
            (),
        )

    def test_wmi_evidence_is_stored(self):
        event_filter = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM Example",
        )

        consumer = WmiEventConsumerSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            consumer_class=(
                "CommandLineEventConsumer"
            ),
            name="Example Consumer",
        )

        binding = WmiEventBindingSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            filter_reference="Example Filter",
            consumer_reference="Example Consumer",
        )

        scan = ScanSnapshot(
            metadata=_metadata(),
            wmi_event_filters=(event_filter,),
            wmi_event_consumers=(consumer,),
            wmi_event_bindings=(binding,),
        )

        self.assertEqual(
            scan.wmi_event_filters,
            (event_filter,),
        )
        self.assertEqual(
            scan.wmi_event_consumers,
            (consumer,),
        )
        self.assertEqual(
            scan.wmi_event_bindings,
            (binding,),
        )


if __name__ == "__main__":
    unittest.main()
