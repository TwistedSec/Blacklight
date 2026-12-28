import unittest

from blacklight.collectors.services import (
    ServiceCollectorError,
    service_from_record,
)


def _record():
    return {
        "ServiceName": "ExampleUserSvc_aadd2",
        "DisplayName": "Example User Service",
        "State": "Stopped",
        "StartMode": "Manual",
        "PathName": (
            r"C:\Windows\System32\svchost.exe"
        ),
        "StartName": None,
        "ServiceType": "Unknown",
        "ServiceTypeValue": 224,
        "ProcessId": None,
    }


class ServiceTypeValueCollectorTests(
    unittest.TestCase
):
    def test_numeric_service_type_is_collected(self):
        service = service_from_record(
            _record()
        )

        self.assertEqual(
            service.service_type_value,
            224,
        )

    def test_missing_numeric_type_is_supported(self):
        record = _record()
        del record["ServiceTypeValue"]

        service = service_from_record(
            record
        )

        self.assertIsNone(
            service.service_type_value
        )

    def test_boolean_numeric_type_rejected(self):
        record = _record()
        record["ServiceTypeValue"] = True

        with self.assertRaises(
            ServiceCollectorError
        ):
            service_from_record(record)


if __name__ == "__main__":
    unittest.main()
