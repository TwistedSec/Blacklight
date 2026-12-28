import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.wmi_subscriptions import (
    WmiSubscriptionCollectorError,
    collect_wmi_subscriptions,
)


def _payload():
    return {
        "Filters": [
            {
                "SubscriptionNamespace": (
                    r"root\subscription"
                ),
                "Name": "SCM Event Log Filter",
                "EventNamespace": r"root\cimv2",
                "QueryLanguage": "WQL",
                "Query": (
                    "select * from "
                    "MSFT_SCMEventLogEvent"
                ),
                "EventAccess": None,
                "CreatorSid": "S-1-5-32-544",
            }
        ],
        "Consumers": [
            {
                "SubscriptionNamespace": (
                    r"root\subscription"
                ),
                "ConsumerClass": (
                    "NTEventLogEventConsumer"
                ),
                "Name": "SCM Event Log Consumer",
                "CreatorSid": "S-1-5-32-544",
                "Properties": [
                    {
                        "Name": "SourceName",
                        "Value": (
                            "Service Control Manager"
                        ),
                        "ValueType": "String",
                    },
                    {
                        "Name": "EventType",
                        "Value": "1",
                        "ValueType": "UInt32",
                    },
                ],
            }
        ],
        "Bindings": [
            {
                "SubscriptionNamespace": (
                    r"root\subscription"
                ),
                "FilterReference": (
                    '__EventFilter '
                    '(Name = "SCM Event Log Filter")'
                ),
                "ConsumerReference": (
                    'NTEventLogEventConsumer '
                    '(Name = "SCM Event Log Consumer")'
                ),
                "CreatorSid": "S-1-5-32-544",
                "DeliverSynchronously": False,
                "DeliveryQos": None,
                "MaintainSecurityContext": False,
                "SlowDownProviders": False,
            }
        ],
    }


def _completed(
    data,
    *,
    returncode=0,
    stderr="",
):
    return subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=(
            data
            if isinstance(data, str)
            else json.dumps(data)
        ),
        stderr=stderr,
    )


class WmiSubscriptionCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_empty_collection_is_supported(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "Filters": [],
                "Consumers": [],
                "Bindings": [],
            }
        )

        result = collect_wmi_subscriptions()

        self.assertEqual(result.filters, ())
        self.assertEqual(result.consumers, ())
        self.assertEqual(result.bindings, ())

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_filter_is_parsed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        result = collect_wmi_subscriptions()
        item = result.filters[0]

        self.assertEqual(
            item.name,
            "SCM Event Log Filter",
        )
        self.assertEqual(
            item.event_namespace,
            r"root\cimv2",
        )
        self.assertEqual(
            item.creator_sid,
            "S-1-5-32-544",
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_consumer_properties_are_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        result = collect_wmi_subscriptions()
        item = result.consumers[0]

        self.assertEqual(
            item.consumer_class,
            "NTEventLogEventConsumer",
        )
        self.assertEqual(
            len(item.properties),
            2,
        )
        self.assertEqual(
            item.properties[0].name,
            "EventType",
        )
        self.assertEqual(
            item.properties[0].value_type,
            "UInt32",
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_consumer_properties_are_sorted(
        self,
        mock_run,
    ):
        data = _payload()

        data["Consumers"][0]["Properties"] = [
            {
                "Name": "Zulu",
                "Value": "2",
                "ValueType": "String",
            },
            {
                "Name": "Alpha",
                "Value": "1",
                "ValueType": "String",
            },
        ]

        mock_run.return_value = _completed(data)

        result = collect_wmi_subscriptions()

        self.assertEqual(
            tuple(
                item.name
                for item in (
                    result.consumers[0].properties
                )
            ),
            ("Alpha", "Zulu"),
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_duplicate_consumer_properties_rejected(
        self,
        mock_run,
    ):
        data = _payload()

        data["Consumers"][0]["Properties"] = [
            {
                "Name": "SourceName",
                "Value": "One",
                "ValueType": "String",
            },
            {
                "Name": "sourcename",
                "Value": "Two",
                "ValueType": "String",
            },
        ]

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "duplicate names",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_binding_is_parsed(
        self,
        mock_run,
    ):
        data = _payload()
        data["Bindings"][0]["DeliveryQos"] = 1
        data["Bindings"][0][
            "MaintainSecurityContext"
        ] = True

        mock_run.return_value = _completed(data)

        item = (
            collect_wmi_subscriptions()
            .bindings[0]
        )

        self.assertEqual(
            item.delivery_qos,
            1,
        )
        self.assertTrue(
            item.maintain_security_context
        )
        self.assertFalse(
            item.deliver_synchronously
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_null_delivery_qos_is_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        item = (
            collect_wmi_subscriptions()
            .bindings[0]
        )

        self.assertIsNone(
            item.delivery_qos
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_evidence_is_sorted(
        self,
        mock_run,
    ):
        data = _payload()

        second_filter = dict(
            data["Filters"][0]
        )
        second_filter["Name"] = "AAA Filter"

        data["Filters"] = [
            data["Filters"][0],
            second_filter,
        ]

        mock_run.return_value = _completed(data)

        result = collect_wmi_subscriptions()

        self.assertEqual(
            tuple(
                item.name
                for item in result.filters
            ),
            (
                "AAA Filter",
                "SCM Event Log Filter",
            ),
        )

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_top_level_must_be_object(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            []
        )

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "must be an object",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_collection_field_must_be_array(
        self,
        mock_run,
    ):
        data = _payload()
        data["Filters"] = {}

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "Filters must be an array",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_binding_boolean_is_validated(
        self,
        mock_run,
    ):
        data = _payload()
        data["Bindings"][0][
            "DeliverSynchronously"
        ] = "False"

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "must be a boolean",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_invalid_json_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "invalid JSON",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run"
    )
    def test_nonzero_exit_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "",
            returncode=1,
            stderr="Access denied",
        )

        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "Access denied",
        ):
            collect_wmi_subscriptions()

    @patch(
        "blacklight.collectors."
        "wmi_subscriptions.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            WmiSubscriptionCollectorError,
            "Unable to launch",
        ):
            collect_wmi_subscriptions()


if __name__ == "__main__":
    unittest.main()
