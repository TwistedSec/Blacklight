import unittest
from types import SimpleNamespace

from blacklight.core.matching import (
    MatchResult,
)
from blacklight.core.winrm_runtime_analysis import (
    analyze_winrm_runtime,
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
        scan_id="scan-winrm-runtime",
        machine_id="bl-machine-test",
        hostname="BLACKLIGHT-TEST",
        started_at=(
            "2026-10-02T18:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T18:01:00-04:00"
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


def _configured_listener(
    *,
    address="*",
    port=5985,
):
    return WinRmListenerSnapshot(
        registry_name="*+HTTP",
        address=address,
        transport="HTTP",
        port=port,
        uri_prefix="wsman",
    )


def _configuration(
    *,
    state="Stopped",
    listener=None,
):
    if listener is None:
        listener = _configured_listener()

    return WinRmConfigurationSnapshot(
        service_present=True,
        wsman_registry_present=True,
        service_registry_present=True,
        listener_registry_present=True,
        policy_registry_present=False,
        service_state=state,
        service_start_mode="Manual",
        allow_remote_requests=1,
        listeners=(listener,),
    )


def _listener(
    *,
    address="0.0.0.0",
    port=5985,
    services=("WinRM",),
):
    return ListenerSnapshot(
        local_address=address,
        local_port=port,
        exposure=(
            ListenerExposure.ALL_INTERFACES
        ),
        process_id=4242,
        process_name="svchost.exe",
        process_path=(
            r"C:\Windows\System32\svchost.exe"
        ),
        services=services,
    )


def _scan(
    *,
    configuration=None,
    listeners=(),
    firewall_rules=(),
    collection_errors=(),
):
    return ScanSnapshot(
        metadata=_metadata(),
        winrm_configuration=configuration,
        tcp_listeners=listeners,
        firewall_rules=firewall_rules,
        collection_errors=collection_errors,
    )


class WinRmRuntimeAnalysisTests(
    unittest.TestCase
):
    def test_missing_winrm_evidence_is_unknown(
        self,
    ):
        result = analyze_winrm_runtime(
            _scan(configuration=None)
        )

        self.assertIsNone(result)

    def test_stopped_service_is_reported(
        self,
    ):
        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(
                    state="Stopped"
                )
            )
        )

        self.assertFalse(
            result.service_running
        )

        self.assertEqual(
            result
            .configured_listeners[0]
            .observed_candidates,
            (),
        )

    def test_running_service_is_reported(
        self,
    ):
        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(
                    state="Running"
                )
            )
        )

        self.assertTrue(
            result.service_running
        )

    def test_wildcard_configuration_matches_port(
        self,
    ):
        listener = _listener()

        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(listener,),
            )
        )

        candidates = (
            result
            .configured_listeners[0]
            .observed_candidates
        )

        self.assertEqual(
            len(candidates),
            1,
        )
        self.assertEqual(
            candidates[0].listener,
            listener,
        )
        self.assertEqual(
            candidates[0].address_match,
            MatchResult.MATCH,
        )
        self.assertEqual(
            candidates[0].service_attribution,
            MatchResult.MATCH,
        )

    def test_wrong_port_is_not_candidate(self):
        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(
                    _listener(port=5986),
                ),
            )
        )

        self.assertEqual(
            result
            .configured_listeners[0]
            .observed_candidates,
            (),
        )

    def test_other_service_is_not_winrm(
        self,
    ):
        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(
                    _listener(
                        services=("ExampleSvc",)
                    ),
                ),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertEqual(
            candidate.service_attribution,
            MatchResult.NO_MATCH,
        )

    def test_missing_service_attribution_is_unknown(
        self,
    ):
        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(
                    _listener(services=()),
                ),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertEqual(
            candidate.service_attribution,
            MatchResult.UNKNOWN,
        )

    def test_specific_ipv4_matches_wildcard_binding(
        self,
    ):
        configuration = _configuration(
            listener=_configured_listener(
                address="IP:192.168.1.50"
            )
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=configuration,
                listeners=(
                    _listener(
                        address="0.0.0.0"
                    ),
                ),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertEqual(
            candidate.address_match,
            MatchResult.MATCH,
        )

    def test_unknown_configured_address_is_preserved(
        self,
    ):
        configuration = _configuration(
            listener=_configured_listener(
                address=None
            )
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=configuration,
                listeners=(
                    _listener(),
                ),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertEqual(
            candidate.address_match,
            MatchResult.UNKNOWN,
        )

    def test_existing_firewall_engine_is_reused(
        self,
    ):
        rule = FirewallRuleSnapshot(
            rule_name="WinRM-Test",
            display_name="WinRM Test",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("5985",),
            remote_addresses=("Any",),
            service="WinRM",
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(
                    _listener(),
                ),
                firewall_rules=(rule,),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertIsNotNone(
            candidate.firewall_correlation
        )
        self.assertEqual(
            candidate
            .firewall_correlation
            .condition_matched_rules,
            (rule,),
        )

    def test_tcp_collector_failure_is_not_empty(
        self,
    ):
        error = SimpleNamespace(
            collector="tcp_listeners"
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                collection_errors=(error,),
            )
        )

        configured = (
            result.configured_listeners[0]
        )

        self.assertFalse(
            result
            .tcp_listener_evidence_available
        )
        self.assertFalse(
            configured.endpoint_match_available
        )
        self.assertIsNone(
            configured.observed_candidates
        )

    def test_firewall_failure_is_not_no_match(
        self,
    ):
        error = SimpleNamespace(
            collector="firewall_rules"
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=_configuration(),
                listeners=(
                    _listener(),
                ),
                collection_errors=(error,),
            )
        )

        candidate = (
            result
            .configured_listeners[0]
            .observed_candidates[0]
        )

        self.assertFalse(
            result
            .firewall_correlation_available
        )
        self.assertIsNone(
            candidate.firewall_correlation
        )

    def test_missing_configured_port_is_unavailable(
        self,
    ):
        configuration = _configuration(
            listener=_configured_listener(
                port=None
            )
        )

        result = analyze_winrm_runtime(
            _scan(
                configuration=configuration,
                listeners=(
                    _listener(),
                ),
            )
        )

        configured = (
            result.configured_listeners[0]
        )

        self.assertFalse(
            configured.endpoint_match_available
        )
        self.assertIsNone(
            configured.observed_candidates
        )


if __name__ == "__main__":
    unittest.main()
