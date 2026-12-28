import unittest

from blacklight.core.rdp_compare import (
    compare_rdp_configuration,
    get_rdp_configuration_change,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)


def _configuration(
    *,
    f_deny=1,
    user_authentication=1,
    port_number=3389,
    service_state="Stopped",
    service_start_mode="Manual",
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=f_deny,
        user_authentication=user_authentication,
        port_number=port_number,
        termservice_present=True,
        termservice_state=service_state,
        termservice_start_mode=(
            service_start_mode
        ),
    )


class RdpComparisonTests(unittest.TestCase):
    def test_identical_configuration_is_unchanged(
        self,
    ):
        configuration = _configuration()

        result = compare_rdp_configuration(
            configuration,
            configuration,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_enable_state_change_detected(self):
        baseline = _configuration(
            f_deny=1
        )
        current = _configuration(
            f_deny=0
        )

        result = compare_rdp_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("f_deny_ts_connections",),
        )

    def test_nla_change_detected(self):
        baseline = _configuration(
            user_authentication=1
        )
        current = _configuration(
            user_authentication=0
        )

        result = compare_rdp_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("user_authentication",),
        )

    def test_port_change_detected(self):
        baseline = _configuration(
            port_number=3389
        )
        current = _configuration(
            port_number=3390
        )

        result = compare_rdp_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("port_number",),
        )

    def test_service_state_change_detected(self):
        baseline = _configuration(
            service_state="Stopped"
        )
        current = _configuration(
            service_state="Running"
        )

        result = compare_rdp_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("termservice_state",),
        )

    def test_multiple_changes_preserve_field_order(
        self,
    ):
        baseline = _configuration(
            f_deny=1,
            port_number=3389,
            service_state="Stopped",
        )
        current = _configuration(
            f_deny=0,
            port_number=3390,
            service_state="Running",
        )

        result = compare_rdp_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            (
                "f_deny_ts_connections",
                "port_number",
                "termservice_state",
            ),
        )

    def test_unchanged_filtered_out(self):
        configuration = _configuration()

        comparison = compare_rdp_configuration(
            configuration,
            configuration,
        )

        self.assertIsNone(
            get_rdp_configuration_change(
                comparison
            )
        )

    def test_modified_change_preserved(self):
        comparison = compare_rdp_configuration(
            _configuration(f_deny=1),
            _configuration(f_deny=0),
        )

        self.assertIs(
            get_rdp_configuration_change(
                comparison
            ),
            comparison,
        )


if __name__ == "__main__":
    unittest.main()
