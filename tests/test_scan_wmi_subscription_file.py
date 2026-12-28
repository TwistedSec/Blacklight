import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata():
    return ScanMetadata(
        scan_id="wmi-file-test",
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


def _filter():
    return WmiEventFilterSnapshot(
        subscription_namespace=r"root\subscription",
        name="SCM Event Log Filter",
        event_namespace=r"root\cimv2",
        query_language="WQL",
        query=(
            "select * from "
            "MSFT_SCMEventLogEvent"
        ),
        creator_sid="S-1-5-32-544",
    )


def _consumer():
    return WmiEventConsumerSnapshot(
        subscription_namespace=r"root\subscription",
        consumer_class="NTEventLogEventConsumer",
        name="SCM Event Log Consumer",
        creator_sid="S-1-5-32-544",
        properties=(
            WmiConsumerPropertySnapshot(
                name="EventType",
                value="1",
                value_type="UInt32",
            ),
            WmiConsumerPropertySnapshot(
                name="SourceName",
                value="Service Control Manager",
                value_type="String",
            ),
        ),
    )


def _binding():
    return WmiEventBindingSnapshot(
        subscription_namespace=r"root\subscription",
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
        delivery_qos=None,
        maintain_security_context=False,
        slow_down_providers=False,
    )


class ScanWmiSubscriptionFileTests(
    unittest.TestCase
):
    def test_wmi_evidence_round_trip(self):
        original = ScanSnapshot(
            metadata=_metadata(),
            wmi_event_filters=(_filter(),),
            wmi_event_consumers=(_consumer(),),
            wmi_event_bindings=(_binding(),),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_nested_consumer_properties_survive(self):
        original = ScanSnapshot(
            metadata=_metadata(),
            wmi_event_consumers=(_consumer(),),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        properties = (
            restored
            .wmi_event_consumers[0]
            .properties
        )

        self.assertEqual(
            properties[0].name,
            "EventType",
        )
        self.assertEqual(
            properties[0].value,
            "1",
        )
        self.assertEqual(
            properties[0].value_type,
            "UInt32",
        )

    def test_legacy_scan_defaults_wmi_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["wmi_event_filters"]
        del data["wmi_event_consumers"]
        del data["wmi_event_bindings"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.wmi_event_filters,
            (),
        )
        self.assertEqual(
            restored.wmi_event_consumers,
            (),
        )
        self.assertEqual(
            restored.wmi_event_bindings,
            (),
        )

    def test_wmi_collection_must_be_sequence(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["wmi_event_filters"] = "bad"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_consumer_properties_must_be_sequence(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_consumers=(_consumer(),),
            )
        )

        data["wmi_event_consumers"][0][
            "properties"
        ] = "bad"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_duplicate_consumer_properties_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_consumers=(_consumer(),),
            )
        )

        data["wmi_event_consumers"][0][
            "properties"
        ] = [
            {
                "name": "SourceName",
                "value": "One",
                "value_type": "String",
            },
            {
                "name": "sourcename",
                "value": "Two",
                "value_type": "String",
            },
        ]

        with self.assertRaisesRegex(
            ScanFileError,
            "duplicate names",
        ):
            scan_from_dict(data)

    def test_binding_boolean_is_validated(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_bindings=(_binding(),),
            )
        )

        data["wmi_event_bindings"][0][
            "deliver_synchronously"
        ] = "False"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
