import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.service import ServiceSnapshot
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="service-file-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-27T20:00:00-04:00",
        completed_at="2026-09-27T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanServiceFileTests(unittest.TestCase):
    def test_service_round_trip(self):
        service = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Running",
            start_mode="Auto",
            path_name=r"C:\Example\service.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=4242,
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            services=(service,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )
        self.assertEqual(
            restored.services,
            (service,),
        )

    def test_legacy_scan_defaults_services_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["services"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.services,
            (),
        )

    def test_services_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["services"] = "ExampleService"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_boolean_process_id_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["services"] = [
            {
                "service_name": "Example",
                "process_id": True,
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
