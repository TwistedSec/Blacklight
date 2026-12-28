import unittest

from blacklight.core.firewall_inbound_scan_analysis import (
    analyze_inbound_scan_change,
    get_inbound_scan_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at="2026-09-27T20:00:00-04:00",
        completed_at="2026-09-27T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _listener(
    *,
    exposure=ListenerExposure.ALL_INTERFACES,
):
    return ListenerSnapshot(
        local_address="0.0.0.0",
        local_port=8080,
        exposure=exposure,
        process_id=100,
        process_name="app.exe",
        process_path=r"C:\App\app.exe",
        profiles=("Public",),
    )


def _rule(
    *,
    display_name="Test Rule",
):
    return FirewallRuleSnapshot(
        rule_name="TestRule",
        display_name=display_name,
        direction="Inbound",
        action="Allow",
        enabled=True,
        profiles=("Public",),
        protocol="TCP",
        local_ports=("8080",),
        program="Any",
        remote_addresses=("Any",),
    )


def _profile(
    name,
    *,
    inbound="Block",
):
    return FirewallProfileSnapshot(
        profile_name=name,
        enabled=True,
        default_inbound_action=inbound,
        default_outbound_action="Allow",
    )


def _network_profile(
    category="Public",
):
    return NetworkConnectionProfileSnapshot(
        interface_alias="Wi-Fi",
        interface_index=5,
        network_category=category,
        network_name="Test Network",
    )


def _scan(
    scan_id,
    *,
    listeners=(),
    rules=(),
    public_inbound="Block",
    private_inbound="Block",
    category="Public",
    machine_id="bl-machine-test",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        tcp_listeners=listeners,
        firewall_rules=rules,
        firewall_profiles=(
            _profile(
                "Private",
                inbound=private_inbound,
            ),
            _profile(
                "Public",
                inbound=public_inbound,
            ),
        ),
        network_connection_profiles=(
            _network_profile(category),
        ),
    )


class FirewallInboundScanAnalysisTests(
    unittest.TestCase
):
    def test_stable_listener_and_policy_are_unchanged(self):
        listener = _listener()
        rule = _rule()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                rules=(rule,),
            ),
            _scan(
                "current",
                listeners=(listener,),
                rules=(rule,),
            ),
        )

        self.assertEqual(len(analyses), 1)
        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertFalse(
            analyses[0].policy_context_changed
        )

    def test_added_listener_changes_context(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                listeners=(listener,),
            ),
        )

        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_removed_listener_changes_context(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
            ),
            _scan("current"),
        )

        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.REMOVED,
        )
        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_default_inbound_change_affects_unchanged_listener(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                public_inbound="Block",
            ),
            _scan(
                "current",
                listeners=(listener,),
                public_inbound="Allow",
            ),
        )

        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_inactive_profile_change_does_not_affect_public_listener(
        self,
    ):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                private_inbound="Block",
            ),
            _scan(
                "current",
                listeners=(listener,),
                private_inbound="Allow",
            ),
        )

        self.assertFalse(
            analyses[0].policy_context_changed
        )

    def test_active_profile_switch_changes_context(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                category="Private",
            ),
            _scan(
                "current",
                listeners=(listener,),
                category="Public",
            ),
        )

        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_matched_firewall_rule_change_changes_context(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                rules=(
                    _rule(
                        display_name="Old Name"
                    ),
                ),
            ),
            _scan(
                "current",
                listeners=(listener,),
                rules=(
                    _rule(
                        display_name="New Name"
                    ),
                ),
            ),
        )

        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_loopback_listener_ignores_profile_policy_change(self):
        listener = _listener(
            exposure=ListenerExposure.LOOPBACK_ONLY
        )

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                public_inbound="Block",
            ),
            _scan(
                "current",
                listeners=(listener,),
                public_inbound="Allow",
            ),
        )

        self.assertFalse(
            analyses[0].policy_context_changed
        )

    def test_different_machine_ids_are_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_inbound_scan_change(
                _scan(
                    "baseline",
                    machine_id="machine-one",
                ),
                _scan(
                    "current",
                    machine_id="machine-two",
                ),
            )

    def test_change_filter_hides_fully_stable_listener(self):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
            ),
            _scan(
                "current",
                listeners=(listener,),
            ),
        )

        self.assertEqual(
            get_inbound_scan_changes(
                analyses
            ),
            (),
        )

    def test_change_filter_keeps_unchanged_listener_with_policy_change(
        self,
    ):
        listener = _listener()

        analyses = analyze_inbound_scan_change(
            _scan(
                "baseline",
                listeners=(listener,),
                public_inbound="Block",
            ),
            _scan(
                "current",
                listeners=(listener,),
                public_inbound="Allow",
            ),
        )

        changes = get_inbound_scan_changes(
            analyses
        )

        self.assertEqual(len(changes), 1)
        self.assertEqual(
            changes[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertTrue(
            changes[0].policy_context_changed
        )


if __name__ == "__main__":
    unittest.main()
