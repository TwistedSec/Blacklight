import unittest

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.wmi_subscription import (
    WmiEventBindingComparison,
    WmiEventConsumerComparison,
    WmiEventFilterComparison,
)


class WmiSubscriptionComparisonModelTests(
    unittest.TestCase
):
    def test_filter_comparison_defaults(self):
        item = WmiEventFilterComparison(
            status=ComparisonStatus.UNCHANGED,
            subscription_namespace=r"root\subscription",
            name="Example Filter",
        )

        self.assertEqual(
            item.changed_fields,
            (),
        )

    def test_consumer_comparison_preserves_identity(self):
        item = WmiEventConsumerComparison(
            status=ComparisonStatus.ADDED,
            subscription_namespace=r"root\subscription",
            consumer_class="CommandLineEventConsumer",
            name="Example Consumer",
        )

        self.assertEqual(
            item.consumer_class,
            "CommandLineEventConsumer",
        )
        self.assertEqual(
            item.name,
            "Example Consumer",
        )

    def test_binding_comparison_preserves_relationship(
        self,
    ):
        item = WmiEventBindingComparison(
            status=ComparisonStatus.REMOVED,
            subscription_namespace=r"root\subscription",
            filter_reference="Filter A",
            consumer_reference="Consumer A",
        )

        self.assertEqual(
            item.filter_reference,
            "Filter A",
        )
        self.assertEqual(
            item.consumer_reference,
            "Consumer A",
        )


if __name__ == "__main__":
    unittest.main()
