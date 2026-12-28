import unittest

from blacklight.core.wmi_subscription_compare import (
    compare_wmi_event_binding,
    compare_wmi_event_binding_sets,
    compare_wmi_event_consumer,
    compare_wmi_event_consumer_sets,
    compare_wmi_event_filter,
    compare_wmi_event_filter_sets,
    get_wmi_event_binding_changes,
    get_wmi_event_consumer_changes,
    get_wmi_event_filter_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


def _filter(
    name="Example Filter",
    *,
    query="SELECT * FROM Example",
):
    return WmiEventFilterSnapshot(
        subscription_namespace=r"root\subscription",
        name=name,
        event_namespace=r"root\cimv2",
        query_language="WQL",
        query=query,
    )


def _consumer(
    name="Example Consumer",
    *,
    properties=(),
):
    return WmiEventConsumerSnapshot(
        subscription_namespace=r"root\subscription",
        consumer_class="CommandLineEventConsumer",
        name=name,
        properties=properties,
    )


def _binding(
    *,
    filter_reference="Filter A",
    consumer_reference="Consumer A",
    delivery_qos=None,
):
    return WmiEventBindingSnapshot(
        subscription_namespace=r"root\subscription",
        filter_reference=filter_reference,
        consumer_reference=consumer_reference,
        delivery_qos=delivery_qos,
    )


class WmiSubscriptionComparisonTests(
    unittest.TestCase
):
    def test_identical_filter_is_unchanged(self):
        item = _filter()

        result = compare_wmi_event_filter(
            item,
            item,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_filter_query_change_is_modified(self):
        result = compare_wmi_event_filter(
            _filter(query="SELECT * FROM Old"),
            _filter(query="SELECT * FROM New"),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("query",),
        )

    def test_filter_add_remove_detected(self):
        added = compare_wmi_event_filter_sets(
            (),
            (_filter(),),
        )
        removed = compare_wmi_event_filter_sets(
            (_filter(),),
            (),
        )

        self.assertEqual(
            added[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            removed[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_consumer_property_order_is_ignored(self):
        one = WmiConsumerPropertySnapshot(
            name="Alpha",
            value="1",
            value_type="String",
        )
        two = WmiConsumerPropertySnapshot(
            name="Zulu",
            value="2",
            value_type="UInt32",
        )

        result = compare_wmi_event_consumer(
            _consumer(
                properties=(one, two),
            ),
            _consumer(
                properties=(two, one),
            ),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_consumer_property_change_is_modified(self):
        before = WmiConsumerPropertySnapshot(
            name="CommandLineTemplate",
            value="old.exe",
            value_type="String",
        )
        after = WmiConsumerPropertySnapshot(
            name="CommandLineTemplate",
            value="new.exe",
            value_type="String",
        )

        result = compare_wmi_event_consumer(
            _consumer(properties=(before,)),
            _consumer(properties=(after,)),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("properties",),
        )

    def test_consumer_add_remove_detected(self):
        added = compare_wmi_event_consumer_sets(
            (),
            (_consumer(),),
        )
        removed = compare_wmi_event_consumer_sets(
            (_consumer(),),
            (),
        )

        self.assertEqual(
            added[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            removed[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_binding_change_is_modified(self):
        result = compare_wmi_event_binding(
            _binding(delivery_qos=None),
            _binding(delivery_qos=1),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("delivery_qos",),
        )

    def test_binding_add_remove_detected(self):
        added = compare_wmi_event_binding_sets(
            (),
            (_binding(),),
        )
        removed = compare_wmi_event_binding_sets(
            (_binding(),),
            (),
        )

        self.assertEqual(
            added[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            removed[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_case_insensitive_filter_identity(self):
        baseline = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"ROOT\SUBSCRIPTION"
            ),
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM Example",
        )

        current = _filter(
            name="example filter"
        )

        result = compare_wmi_event_filter(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_duplicate_filter_identity_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate WMI event filter",
        ):
            compare_wmi_event_filter_sets(
                (
                    _filter("Example"),
                    _filter("EXAMPLE"),
                ),
                (),
            )

    def test_direct_identity_mismatch_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "identities must match",
        ):
            compare_wmi_event_consumer(
                _consumer("One"),
                _consumer("Two"),
            )

    def test_change_filters_hide_unchanged(self):
        filters = compare_wmi_event_filter_sets(
            (_filter(),),
            (_filter(),),
        )
        consumers = compare_wmi_event_consumer_sets(
            (_consumer(),),
            (_consumer(),),
        )
        bindings = compare_wmi_event_binding_sets(
            (_binding(),),
            (_binding(),),
        )

        self.assertEqual(
            get_wmi_event_filter_changes(filters),
            (),
        )
        self.assertEqual(
            get_wmi_event_consumer_changes(consumers),
            (),
        )
        self.assertEqual(
            get_wmi_event_binding_changes(bindings),
            (),
        )


if __name__ == "__main__":
    unittest.main()
