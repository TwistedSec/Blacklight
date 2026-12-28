import unittest

from blacklight.core.change_reference import (
    WMI_EVENT_BINDING_CATEGORY,
    WMI_EVENT_CONSUMER_CATEGORY,
    WMI_EVENT_FILTER_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.review import ChangeReference
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="bl-machine-test",
        hostname="TEST-PC",
        started_at="2026-10-05T20:00:00-04:00",
        completed_at="2026-10-05T20:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _filter():
    return WmiEventFilterSnapshot(
        subscription_namespace=r"root\subscription",
        name="Example Filter",
        event_namespace=r"root\cimv2",
        query_language="WQL",
        query="SELECT * FROM Example",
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
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        wmi_event_filters=filters,
        wmi_event_consumers=consumers,
        wmi_event_bindings=bindings,
    )


class WmiSubscriptionChangeReferenceTests(
    unittest.TestCase
):
    def test_added_subscription_objects_create_references(
        self,
    ):
        baseline = _scan("baseline")

        current = _scan(
            "current",
            filters=(_filter(),),
            consumers=(_consumer(),),
            bindings=(_binding(),),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.wmi_event_filters,
            (
                ChangeReference(
                    category=WMI_EVENT_FILTER_CATEGORY,
                    identity=(
                        r"root\subscription",
                        "example filter",
                    ),
                ),
            ),
        )

        self.assertEqual(
            references.wmi_event_consumers,
            (
                ChangeReference(
                    category=WMI_EVENT_CONSUMER_CATEGORY,
                    identity=(
                        r"root\subscription",
                        "commandlineeventconsumer",
                        "example consumer",
                    ),
                ),
            ),
        )

        self.assertEqual(
            references.wmi_event_bindings,
            (
                ChangeReference(
                    category=WMI_EVENT_BINDING_CATEGORY,
                    identity=(
                        r"root\subscription",
                        "example filter",
                        "example consumer",
                    ),
                ),
            ),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            3,
        )


    def test_failed_wmi_collection_makes_all_channels_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="wmi_subscriptions",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = _scan(
            "baseline",
            filters=(_filter(),),
            consumers=(_consumer(),),
            bindings=(_binding(),),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.wmi_event_filters
        )
        self.assertIsNone(
            references.wmi_event_consumers
        )
        self.assertIsNone(
            references.wmi_event_bindings
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        channels = {
            channel.name: channel
            for channel in state.channels
        }

        for name in (
            "wmi_event_filters",
            "wmi_event_consumers",
            "wmi_event_bindings",
        ):
            with self.subTest(channel=name):
                self.assertFalse(
                    channels[name].available
                )


if __name__ == "__main__":
    unittest.main()
