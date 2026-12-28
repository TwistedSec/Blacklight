import unittest

from blacklight.models.baseline import (
    BASELINE_FORMAT_VERSION,
    BaselineMetadata,
    BaselineSnapshot,
)
from blacklight.models.firewall import FirewallRuleSnapshot


class BaselineMetadataTests(unittest.TestCase):
    def test_metadata_fields_are_stored(self):
        metadata = BaselineMetadata(
            baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="OFFICE-PC-01",
            captured_at="2026-09-21T13:40:00-04:00",
            user_account=r"OFFICE-PC-01\Alex",
            blacklight_version="0.3.0",
            windows_name="Windows 11 Pro",
            windows_version="24H2",
            windows_build="26100",
            architecture="AMD64",
        )

        self.assertEqual(
            metadata.baseline_id,
            "baseline-test-001",
        )
        self.assertEqual(
            metadata.machine_id,
            "machine-test-001",
        )
        self.assertEqual(
            metadata.hostname,
            "OFFICE-PC-01",
        )
        self.assertEqual(
            metadata.user_account,
            r"OFFICE-PC-01\Alex",
        )
        self.assertEqual(
            metadata.blacklight_version,
            "0.3.0",
        )
        self.assertEqual(
            metadata.windows_build,
            "26100",
        )
        self.assertEqual(
            metadata.baseline_format_version,
            BASELINE_FORMAT_VERSION,
        )

    def test_default_baseline_format_version_is_one(self):
        metadata = BaselineMetadata(
            baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="TEST-PC",
            captured_at="2026-09-21T13:40:00-04:00",
            user_account=r"TEST-PC\Alex",
            blacklight_version="0.3.0",
            windows_name="Windows 11 Pro",
            windows_version="24H2",
            windows_build="26100",
            architecture="AMD64",
        )

        self.assertEqual(
            metadata.baseline_format_version,
            1,
        )


class BaselineSnapshotTests(unittest.TestCase):
    def test_baseline_snapshot_defaults_to_no_firewall_rules(self):
        metadata = BaselineMetadata(
            baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
        )

        snapshot = BaselineSnapshot(metadata=metadata)

        self.assertEqual(snapshot.metadata, metadata)
        self.assertEqual(snapshot.firewall_rules, ())

    def test_baseline_snapshot_stores_firewall_rules(self):
        metadata = BaselineMetadata(
            baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
        )

        firewall_rule = FirewallRuleSnapshot(
            rule_name="Allow8080",
            display_name="Allow TCP 8080",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        snapshot = BaselineSnapshot(
            metadata=metadata,
            firewall_rules=(firewall_rule,),
        )

        self.assertEqual(
            snapshot.firewall_rules,
            (firewall_rule,),
        )


if __name__ == "__main__":
    unittest.main()
