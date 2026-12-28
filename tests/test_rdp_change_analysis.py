import unittest

from blacklight.core.rdp_change_analysis import (
    RdpChangeCategory,
    analyze_rdp_change,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationComparison,
    RdpConfigurationSnapshot,
)


def _configuration():
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=1,
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state="Stopped",
        termservice_start_mode="Manual",
    )


def _comparison(
    status,
    *,
    changed_fields=(),
):
    configuration = _configuration()

    return RdpConfigurationComparison(
        status=status,
        baseline=configuration,
        current=configuration,
        changed_fields=changed_fields,
    )


class RdpChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_configuration(self):
        result = analyze_rdp_change(
            _comparison(
                ComparisonStatus.UNCHANGED
            )
        )

        self.assertEqual(
            result.category,
            RdpChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_service_state_is_runtime_only(self):
        result = analyze_rdp_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                changed_fields=(
                    "termservice_state",
                ),
            )
        )

        self.assertEqual(
            result.category,
            RdpChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_configuration_fields_are_classified(
        self,
    ):
        fields = (
            "terminal_server_key_present",
            "rdp_tcp_key_present",
            "f_deny_ts_connections",
            "user_authentication",
            "port_number",
            "termservice_present",
            "termservice_start_mode",
        )

        for field_name in fields:
            with self.subTest(
                field_name=field_name
            ):
                result = analyze_rdp_change(
                    _comparison(
                        ComparisonStatus.MODIFIED,
                        changed_fields=(
                            field_name,
                        ),
                    )
                )

                self.assertEqual(
                    result.category,
                    RdpChangeCategory.CONFIGURATION,
                )
                self.assertFalse(
                    result.runtime_changed
                )
                self.assertTrue(
                    result.configuration_changed
                )

    def test_configuration_has_priority_over_runtime(
        self,
    ):
        result = analyze_rdp_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                changed_fields=(
                    "f_deny_ts_connections",
                    "termservice_state",
                ),
            )
        )

        self.assertEqual(
            result.category,
            RdpChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_unrecognized_field_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "unrecognized changed fields",
        ):
            analyze_rdp_change(
                _comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "mystery_field",
                    ),
                )
            )

    def test_added_status_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Unsupported RDP comparison status",
        ):
            analyze_rdp_change(
                _comparison(
                    ComparisonStatus.ADDED
                )
            )


if __name__ == "__main__":
    unittest.main()
