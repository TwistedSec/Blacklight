import unittest

from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


class WmiSubscriptionModelTests(
    unittest.TestCase
):
    def test_event_filter_preserves_query(self):
        item = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            name="SCM Event Log Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query=(
                "select * from "
                "MSFT_SCMEventLogEvent"
            ),
            creator_sid="S-1-5-32-544",
        )

        self.assertEqual(
            item.query_language,
            "WQL",
        )
        self.assertIn(
            "MSFT_SCMEventLogEvent",
            item.query,
        )

    def test_consumer_supports_class_specific_properties(
        self,
    ):
        item = WmiEventConsumerSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            consumer_class=(
                "NTEventLogEventConsumer"
            ),
            name="SCM Event Log Consumer",
            creator_sid="S-1-5-32-544",
            properties=(
                WmiConsumerPropertySnapshot(
                    name="SourceName",
                    value="Service Control Manager",
                    value_type="String",
                ),
                WmiConsumerPropertySnapshot(
                    name="EventType",
                    value="1",
                    value_type="UInt8",
                ),
            ),
        )

        self.assertEqual(
            item.consumer_class,
            "NTEventLogEventConsumer",
        )
        self.assertEqual(
            len(item.properties),
            2,
        )

    def test_binding_preserves_relationship(self):
        item = WmiEventBindingSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            filter_reference=(
                '__EventFilter '
                '(Name = "SCM Event Log Filter")'
            ),
            consumer_reference=(
                'NTEventLogEventConsumer '
                '(Name = "SCM Event Log Consumer")'
            ),
            creator_sid="S-1-5-32-544",
            deliver_synchronously=False,
            maintain_security_context=False,
            slow_down_providers=False,
        )

        self.assertIn(
            "SCM Event Log Filter",
            item.filter_reference,
        )
        self.assertIn(
            "SCM Event Log Consumer",
            item.consumer_reference,
        )

    def test_consumer_properties_default_empty(self):
        item = WmiEventConsumerSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            consumer_class=(
                "CommandLineEventConsumer"
            ),
            name="Example Consumer",
        )

        self.assertEqual(
            item.properties,
            (),
        )

    def test_filter_preserves_event_access(self):
        item = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM Example",
            event_access="O:BAG:BAD:(A;;0x1;;;BA)",
        )

        self.assertEqual(
            item.event_access,
            "O:BAG:BAD:(A;;0x1;;;BA)",
        )

    def test_binding_preserves_delivery_qos(self):
        item = WmiEventBindingSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            filter_reference="Filter",
            consumer_reference="Consumer",
            delivery_qos=1,
        )

        self.assertEqual(
            item.delivery_qos,
            1,
        )


if __name__ == "__main__":
    unittest.main()
