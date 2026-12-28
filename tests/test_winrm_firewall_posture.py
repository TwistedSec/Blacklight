import unittest
from types import SimpleNamespace

from blacklight.core.matching import (
    MatchResult,
)
from blacklight.core.winrm_firewall_posture import (
    analyze_winrm_firewall_posture,
)
from blacklight.models.firewall import (
    FirewallRuleSnapshot,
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
        scan_id="scan-winrm-firewall",
        machine_id="bl-machine-test",
        hostname="BLACKLIGHT-TEST",
        started_at=(
            "2026-10-02T19:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T19:01:00-04:00"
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


def _listener(
    *,
    port=5985,
):
    return WinRmListenerSnapshot(
        registry_name="*+HTTP",
        address="*",
        transport="HTTP",
        port=port,
        uri_prefix="wsman",
    )


def _configuration(
    *,
    listener=None,
):
    if listener is None:
        listener = _listener()

    return WinRmConfigurationSnapshot(
        service_present=True,
        wsman_registry_present=True,
        service_registry_present=True,
        listener_registry_present=True,
        policy_registry_present=False,
        service_state="Stopped",
        service_start_mode="Manual",
        allow_remote_requests=1,
        listeners=(listener,),
    )


def _rule(
    *,
    rule_name="WINRM-HTTP-In-TCP",
    display_name=(
        "Windows Remote Management (HTTP-In)"
    ),
    enabled=False,
    direction="Inbound",
    action="Allow",
    profiles=("Public",),
    protocol="TCP",
    local_ports=("5985",),
    remote_addresses=("LocalSubnet",),
    program="System",
    service="Any",
):
    return FirewallRuleSnapshot(
        rule_name=rule_name,
        display_name=display_name,
        direction=direction,
        action=action,
        enabled=enabled,
        profiles=profiles,
        protocol=protocol,
        local_ports=local_ports,
        local_addresses=("Any",),
        remote_addresses=remote_addresses,
        program=program,
        service=service,
        interfaces=("Any",),
        interface_types=("Any",),
    )


def _scan(
    *,
    configuration=None,
    rules=(),
    errors=(),
):
    return ScanSnapshot(
        metadata=_metadata(),
        winrm_configuration=configuration,
        firewall_rules=rules,
        collection_errors=errors,
    )


class WinRmFirewallPostureTests(
    unittest.TestCase
):
    def test_firewall_failure_is_unknown(
        self,
    ):
        error = SimpleNamespace(
            collector="firewall_rules"
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                errors=(error,),
            )
        )

        self.assertFalse(
            result.firewall_evidence_available
        )
        self.assertIsNone(
            result.related_rules
        )
        self.assertIsNone(
            result
            .configured_listeners[0]
            .rule_relationships
        )

    def test_successful_empty_collection_is_empty(
        self,
    ):
        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
            )
        )

        self.assertTrue(
            result.firewall_evidence_available
        )
        self.assertEqual(
            result.related_rules,
            (),
        )
        self.assertEqual(
            result
            .configured_listeners[0]
            .rule_relationships,
            (),
        )

    def test_missing_winrm_configuration_keeps_firewall_evidence(
        self,
    ):
        rule = _rule()

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=None,
                rules=(rule,),
            )
        )

        self.assertFalse(
            result.winrm_configuration_available
        )
        self.assertIsNone(
            result.configured_listeners
        )
        self.assertEqual(
            len(result.related_rules),
            1,
        )

    def test_remote_firewall_admin_rule_is_not_winrm(
        self,
    ):
        rule = _rule(
            rule_name="RemoteFwAdmin-In-TCP",
            display_name=(
                "Windows Defender Firewall "
                "Remote Management (RPC)"
            ),
            local_ports=("RPC",),
            service="policyagent",
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            result.related_rules,
            (),
        )

    def test_standard_winrm_rule_matches_5985(
        self,
    ):
        rule = _rule()

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        relationship = (
            result
            .configured_listeners[0]
            .rule_relationships[0]
        )

        self.assertEqual(
            relationship.endpoint_match,
            MatchResult.MATCH,
        )

    def test_compatibility_rule_is_related_but_not_endpoint_match(
        self,
    ):
        rule = _rule(
            rule_name=(
                "WINRM-HTTP-Compat-In-TCP"
            ),
            display_name=(
                "Windows Remote Management - "
                "Compatibility Mode (HTTP-In)"
            ),
            local_ports=("80",),
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            len(result.related_rules),
            1,
        )

        relationship = (
            result
            .configured_listeners[0]
            .rule_relationships[0]
        )

        self.assertEqual(
            relationship.endpoint_match,
            MatchResult.NO_MATCH,
        )

    def test_custom_matching_port_rule_is_related(
        self,
    ):
        rule = _rule(
            rule_name="Custom-Admin-Rule",
            display_name="Custom Admin Rule",
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            len(result.related_rules),
            1,
        )

        self.assertEqual(
            result
            .configured_listeners[0]
            .rule_relationships[0]
            .endpoint_match,
            MatchResult.MATCH,
        )

    def test_wrong_explicit_service_excludes_custom_rule(
        self,
    ):
        rule = _rule(
            rule_name="Custom-Other-Service",
            display_name="Custom Other Service",
            service="ExampleSvc",
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            result.related_rules,
            (),
        )

    def test_local_subnet_scope_is_not_broad(
        self,
    ):
        rule = _rule(
            remote_addresses=("LocalSubnet",)
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertFalse(
            result
            .related_rules[0]
            .broad_remote_scope
        )

    def test_any_remote_scope_is_broad(
        self,
    ):
        rule = _rule(
            remote_addresses=("Any",)
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertTrue(
            result
            .related_rules[0]
            .broad_remote_scope
        )

    def test_named_outbound_rule_is_preserved_but_not_endpoint_match(
        self,
    ):
        rule = _rule(
            direction="Outbound"
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            len(result.related_rules),
            1,
        )

        self.assertEqual(
            result
            .configured_listeners[0]
            .rule_relationships[0]
            .endpoint_match,
            MatchResult.NO_MATCH,
        )

    def test_missing_configured_port_is_unknown(
        self,
    ):
        rule = _rule()

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(
                    listener=_listener(
                        port=None
                    )
                ),
                rules=(rule,),
            )
        )

        self.assertEqual(
            result
            .configured_listeners[0]
            .rule_relationships[0]
            .endpoint_match,
            MatchResult.UNKNOWN,
        )

    def test_generic_any_rule_is_not_related(
        self,
    ):
        rule = _rule(
            rule_name="Generic-Allow-Inbound",
            display_name="Generic Allow Inbound",
            protocol="Any",
            local_ports=("Any",),
            service="Any",
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            result.related_rules,
            (),
        )

    def test_generic_tcp_any_port_rule_is_not_related(
        self,
    ):
        rule = _rule(
            rule_name="Generic-TCP-Allow",
            display_name="Generic TCP Allow",
            protocol="TCP",
            local_ports=("Any",),
            service="Any",
        )

        result = analyze_winrm_firewall_posture(
            _scan(
                configuration=_configuration(),
                rules=(rule,),
            )
        )

        self.assertEqual(
            result.related_rules,
            (),
        )


if __name__ == "__main__":
    unittest.main()
