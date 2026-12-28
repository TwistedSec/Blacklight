import unittest
from types import SimpleNamespace

from blacklight.core.winrm_current_state_analysis import (
    analyze_winrm_current_state,
)
from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.winrm import (
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


def _metadata():
    return ScanMetadata(
        scan_id="scan-winrm-current",
        machine_id="bl-machine-test",
        hostname="BLACKLIGHT-TEST",
        started_at=(
            "2026-10-02T19:30:00-04:00"
        ),
        completed_at=(
            "2026-10-02T19:31:00-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=(
            r"BLACKLIGHT-TEST\Alex"
        ),
    )


def _configuration(
    *,
    state="Stopped",
):
    return WinRmConfigurationSnapshot(
        service_present=True,
        wsman_registry_present=True,
        service_registry_present=True,
        listener_registry_present=True,
        policy_registry_present=False,
        service_state=state,
        service_start_mode="Manual",
        allow_remote_requests=1,
        listeners=(
            WinRmListenerSnapshot(
                registry_name="*+HTTP",
                address="*",
                transport="HTTP",
                port=5985,
                uri_prefix="wsman",
            ),
        ),
    )


def _listener():
    return ListenerSnapshot(
        local_address="0.0.0.0",
        local_port=5985,
        exposure=(
            ListenerExposure.ALL_INTERFACES
        ),
        process_id=4242,
        process_name="svchost.exe",
        process_path=(
            r"C:\Windows\System32\svchost.exe"
        ),
        services=("WinRM",),
    )


def _rule():
    return FirewallRuleSnapshot(
        rule_name="WINRM-HTTP-In-TCP",
        display_name=(
            "Windows Remote Management (HTTP-In)"
        ),
        direction="Inbound",
        action="Allow",
        enabled=False,
        profiles=("Public",),
        protocol="TCP",
        local_ports=("5985",),
        local_addresses=("Any",),
        remote_addresses=("LocalSubnet",),
        program="System",
        service="Any",
        interfaces=("Any",),
        interface_types=("Any",),
    )


def _scan(
    *,
    configuration=None,
    listeners=(),
    rules=(),
    errors=(),
):
    return ScanSnapshot(
        metadata=_metadata(),
        winrm_configuration=configuration,
        tcp_listeners=listeners,
        firewall_rules=rules,
        collection_errors=errors,
    )


class WinRmCurrentStateAnalysisTests(
    unittest.TestCase
):
    def test_combines_runtime_and_firewall_views(
        self,
    ):
        result = analyze_winrm_current_state(
            _scan(
                configuration=_configuration(),
                listeners=(_listener(),),
                rules=(_rule(),),
            )
        )

        self.assertIsNotNone(
            result.runtime
        )
        self.assertTrue(
            result
            .firewall
            .winrm_configuration_available
        )
        self.assertEqual(
            len(
                result
                .firewall
                .related_rules
            ),
            1,
        )

    def test_missing_configuration_keeps_firewall_view(
        self,
    ):
        result = analyze_winrm_current_state(
            _scan(
                configuration=None,
                rules=(_rule(),),
            )
        )

        self.assertIsNone(
            result.runtime
        )
        self.assertFalse(
            result
            .firewall
            .winrm_configuration_available
        )
        self.assertEqual(
            len(
                result
                .firewall
                .related_rules
            ),
            1,
        )

    def test_tcp_failure_only_degrades_runtime_socket_evidence(
        self,
    ):
        error = SimpleNamespace(
            collector="tcp_listeners"
        )

        result = analyze_winrm_current_state(
            _scan(
                configuration=_configuration(),
                rules=(_rule(),),
                errors=(error,),
            )
        )

        self.assertIsNotNone(
            result.runtime
        )
        self.assertFalse(
            result
            .runtime
            .tcp_listener_evidence_available
        )
        self.assertTrue(
            result
            .firewall
            .firewall_evidence_available
        )

    def test_firewall_failure_preserves_runtime_socket_evidence(
        self,
    ):
        error = SimpleNamespace(
            collector="firewall_rules"
        )

        result = analyze_winrm_current_state(
            _scan(
                configuration=_configuration(),
                listeners=(_listener(),),
                errors=(error,),
            )
        )

        self.assertTrue(
            result
            .runtime
            .tcp_listener_evidence_available
        )
        self.assertFalse(
            result
            .runtime
            .firewall_correlation_available
        )
        self.assertFalse(
            result
            .firewall
            .firewall_evidence_available
        )
        self.assertIsNone(
            result
            .firewall
            .related_rules
        )

    def test_stopped_service_does_not_hide_configuration_posture(
        self,
    ):
        result = analyze_winrm_current_state(
            _scan(
                configuration=_configuration(
                    state="Stopped"
                ),
                rules=(_rule(),),
            )
        )

        self.assertFalse(
            result.runtime.service_running
        )
        self.assertEqual(
            result
            .runtime
            .configured_listeners[0]
            .observed_candidates,
            (),
        )
        self.assertEqual(
            len(
                result
                .firewall
                .related_rules
            ),
            1,
        )
        self.assertFalse(
            result
            .firewall
            .related_rules[0]
            .rule
            .enabled
        )


if __name__ == "__main__":
    unittest.main()
