import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.service import ServiceSnapshot


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="scan-service-001",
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


class ScanServiceTests(unittest.TestCase):
    def test_services_default_to_empty_tuple(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.services,
            (),
        )

    def test_services_are_stored(self):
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

        scan = ScanSnapshot(
            metadata=_metadata(),
            services=(service,),
        )

        self.assertEqual(
            scan.services,
            (service,),
        )


if __name__ == "__main__":
    unittest.main()
