import unittest

from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.scan import (
    SCAN_FORMAT_VERSION,
    CollectionErrorSnapshot,
    PackageInstallLocationSnapshot,
    ScanMetadata,
    ScanSnapshot,
)


class ScanMetadataTests(unittest.TestCase):
    def test_scan_metadata_fields_are_stored(self):
        metadata = ScanMetadata(
            scan_id="scan-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

        self.assertEqual(metadata.scan_id, "scan-001")
        self.assertEqual(
            metadata.machine_id,
            "machine-test-001",
        )
        self.assertEqual(
            metadata.started_at,
            "2026-09-21T19:44:30-04:00",
        )
        self.assertEqual(
            metadata.completed_at,
            "2026-09-21T19:45:00-04:00",
        )
        self.assertTrue(metadata.is_elevated)
        self.assertTrue(metadata.scan_complete)
        self.assertEqual(
            metadata.user_account,
            r"BLACKLIGHT-TEST\Alex",
        )
        self.assertEqual(
            metadata.scan_format_version,
            SCAN_FORMAT_VERSION,
        )

    def test_scan_snapshot_defaults_to_no_firewall_rules(self):
        metadata = ScanMetadata(
            scan_id="scan-002",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=False,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

        snapshot = ScanSnapshot(metadata=metadata)

        self.assertEqual(snapshot.metadata, metadata)
        self.assertEqual(snapshot.firewall_rules, ())

    def test_scan_snapshot_stores_firewall_rules(self):
        metadata = ScanMetadata(
            scan_id="scan-003",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

        rule = FirewallRuleSnapshot(
            rule_name="Allow8080",
            display_name="Allow TCP 8080",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        snapshot = ScanSnapshot(
            metadata=metadata,
            firewall_rules=(rule,),
        )

        self.assertEqual(snapshot.firewall_rules, (rule,))


    def test_scan_snapshot_defaults_to_empty_collected_state(self):
        metadata = ScanMetadata(
            scan_id="scan-004",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

        snapshot = ScanSnapshot(metadata=metadata)

        self.assertEqual(snapshot.tcp_listeners, ())
        self.assertEqual(snapshot.firewall_rules, ())
        self.assertEqual(snapshot.system_addresses, ())
        self.assertEqual(
            snapshot.package_install_locations,
            (),
        )
        self.assertEqual(snapshot.collection_errors, ())

    def test_scan_snapshot_stores_complete_collected_state(self):
        metadata = ScanMetadata(
            scan_id="scan-005",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=False,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4242,
            process_name="example",
        )

        package = PackageInstallLocationSnapshot(
            package_family_name="Example.App_abc",
            install_locations=(
                r"C:\Program Files\WindowsApps\Example",
            ),
        )

        error = CollectionErrorSnapshot(
            collector="firewall_rules",
            error_type="FirewallRuleCollectorError",
            message="Example failure",
        )

        snapshot = ScanSnapshot(
            metadata=metadata,
            tcp_listeners=(listener,),
            system_addresses=("192.168.1.50",),
            package_install_locations=(package,),
            collection_errors=(error,),
        )

        self.assertEqual(
            snapshot.tcp_listeners,
            (listener,),
        )
        self.assertEqual(
            snapshot.system_addresses,
            ("192.168.1.50",),
        )
        self.assertEqual(
            snapshot.package_install_locations,
            (package,),
        )
        self.assertEqual(
            snapshot.collection_errors,
            (error,),
        )
        self.assertTrue(
            snapshot.collection_errors[0].affects_completeness
        )


if __name__ == "__main__":
    unittest.main()


class ScanExtendedSystemMetadataTests(unittest.TestCase):
    def test_extended_system_context_is_stored(self):
        metadata = ScanMetadata(
            scan_id="scan-system-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11",
            windows_version="10.0.26200",
            windows_build="26200",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\Alex",
            windows_product="Windows 10 Pro",
            windows_edition="Professional",
            supported_os=True,
            support_status="Supported - Windows 11",
        )

        self.assertEqual(
            metadata.windows_product,
            "Windows 10 Pro",
        )
        self.assertEqual(
            metadata.windows_edition,
            "Professional",
        )
        self.assertTrue(metadata.supported_os)
        self.assertEqual(
            metadata.support_status,
            "Supported - Windows 11",
        )
