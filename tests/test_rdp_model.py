import unittest
from dataclasses import FrozenInstanceError

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationComparison,
    RdpConfigurationSnapshot,
)


class RdpModelTests(unittest.TestCase):
    def test_configuration_preserves_observed_values(self):
        snapshot = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
            f_deny_ts_connections=1,
            user_authentication=1,
            port_number=3389,
            termservice_present=True,
            termservice_state="Stopped",
            termservice_start_mode="Manual",
        )

        self.assertEqual(
            snapshot.f_deny_ts_connections,
            1,
        )
        self.assertEqual(
            snapshot.user_authentication,
            1,
        )
        self.assertEqual(
            snapshot.port_number,
            3389,
        )
        self.assertEqual(
            snapshot.termservice_state,
            "Stopped",
        )
        self.assertEqual(
            snapshot.termservice_start_mode,
            "Manual",
        )

    def test_unavailable_values_remain_unknown(self):
        snapshot = RdpConfigurationSnapshot(
            terminal_server_key_present=False,
            rdp_tcp_key_present=False,
        )

        self.assertIsNone(
            snapshot.f_deny_ts_connections
        )
        self.assertIsNone(
            snapshot.user_authentication
        )
        self.assertIsNone(
            snapshot.port_number
        )
        self.assertFalse(
            snapshot.termservice_present
        )
        self.assertIsNone(
            snapshot.termservice_state
        )

    def test_snapshot_is_immutable(self):
        snapshot = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
        )

        with self.assertRaises(
            FrozenInstanceError
        ):
            snapshot.port_number = 3389

    def test_comparison_preserves_changed_fields(self):
        baseline = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
            f_deny_ts_connections=1,
        )

        current = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
            f_deny_ts_connections=0,
        )

        comparison = RdpConfigurationComparison(
            status=ComparisonStatus.MODIFIED,
            baseline=baseline,
            current=current,
            changed_fields=(
                "f_deny_ts_connections",
            ),
        )

        self.assertEqual(
            comparison.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            comparison.changed_fields,
            (
                "f_deny_ts_connections",
            ),
        )


if __name__ == "__main__":
    unittest.main()
