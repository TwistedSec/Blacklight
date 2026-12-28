import unittest

from blacklight.core.firewall_egress_scan_analysis import (
    analyze_outbound_scan_change,
    get_outbound_policy_context_changes,
    get_outbound_scan_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
)
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="bl-machine-test",
        hostname="TEST-PC",
        started_at="2026-09-27T01:00:00-04:00",
        completed_at="2026-09-27T01:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _rule(
    name="Rule",
    *,
    direction="Outbound",
    profiles=("Public",),
    enabled=True,
):
    return FirewallRuleSnapshot(
        rule_name=name,
        display_name=name,
        direction=direction,
        action="Allow",
        enabled=enabled,
        profiles=profiles,
    )


def _firewall_profile(
    name,
    *,
    outbound="Allow",
):
    return FirewallProfileSnapshot(
        profile_name=name,
        enabled=True,
        default_inbound_action="Block",
        default_outbound_action=outbound,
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
    rules=(),
    outbound="Allow",
    category="Public",
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        firewall_rules=rules,
        firewall_profiles=(
            _firewall_profile(
                "Private",
                outbound=outbound,
            ),
            _firewall_profile(
                "Public",
                outbound=outbound,
            ),
        ),
        network_connection_profiles=(
            _network_profile(category),
        ),
    )


class FirewallEgressScanAnalysisTests(
    unittest.TestCase
):
    def test_stable_outbound_rule_has_stable_context(self):
        rule = _rule()

        analyses = analyze_outbound_scan_change(
            _scan(
                "baseline",
                rules=(rule,),
            ),
            _scan(
                "current",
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

    def test_added_outbound_rule_is_analyzed(self):
        analyses = analyze_outbound_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                rules=(_rule(),),
            ),
        )

        self.assertEqual(len(analyses), 1)
        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_inbound_only_change_is_ignored(self):
        analyses = analyze_outbound_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                rules=(
                    _rule(
                        "InboundRule",
                        direction="Inbound",
                    ),
                ),
            ),
        )

        self.assertEqual(
            analyses,
            (),
        )

    def test_default_outbound_change_affects_unchanged_rule(self):
        rule = _rule()

        analyses = analyze_outbound_scan_change(
            _scan(
                "baseline",
                rules=(rule,),
                outbound="Block",
            ),
            _scan(
                "current",
                rules=(rule,),
                outbound="Allow",
            ),
        )

        self.assertEqual(
            analyses[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_active_profile_switch_affects_any_rule(self):
        rule = _rule(
            profiles=("Any",)
        )

        baseline = _scan(
            "baseline",
            rules=(rule,),
            category="Private",
        )

        current = _scan(
            "current",
            rules=(rule,),
            category="Public",
        )

        analyses = analyze_outbound_scan_change(
            baseline,
            current,
        )

        self.assertTrue(
            analyses[0].policy_context_changed
        )

    def test_policy_context_filter_hides_stable_items(self):
        stable = _rule("StableRule")
        added = _rule("AddedRule")

        analyses = analyze_outbound_scan_change(
            _scan(
                "baseline",
                rules=(stable,),
            ),
            _scan(
                "current",
                rules=(
                    stable,
                    added,
                ),
            ),
        )

        changes = (
            get_outbound_policy_context_changes(
                analyses
            )
        )

        self.assertEqual(len(changes), 1)
        self.assertEqual(
            changes[0].rule_name,
            "AddedRule",
        )

    def test_different_machine_ids_are_rejected(self):
        baseline = _scan(
            "baseline",
            rules=(_rule(),),
        )

        current = _scan(
            "current",
            rules=(_rule(),),
        )

        current_metadata = ScanMetadata(
            scan_id=current.metadata.scan_id,
            machine_id="bl-different-machine",
            hostname=current.metadata.hostname,
            started_at=current.metadata.started_at,
            completed_at=current.metadata.completed_at,
            blacklight_version=(
                current.metadata.blacklight_version
            ),
            windows_name=current.metadata.windows_name,
            windows_version=current.metadata.windows_version,
            windows_build=current.metadata.windows_build,
            architecture=current.metadata.architecture,
            is_elevated=current.metadata.is_elevated,
            scan_complete=current.metadata.scan_complete,
            user_account=current.metadata.user_account,
        )

        current = ScanSnapshot(
            metadata=current_metadata,
            firewall_rules=current.firewall_rules,
            firewall_profiles=current.firewall_profiles,
            network_connection_profiles=(
                current.network_connection_profiles
            ),
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_outbound_scan_change(
                baseline,
                current,
            )

    def test_change_filter_includes_added_rule(self):
        analyses = analyze_outbound_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                rules=(_rule("AddedRule"),),
            ),
        )

        changes = get_outbound_scan_changes(
            analyses
        )

        self.assertEqual(len(changes), 1)
        self.assertEqual(
            changes[0].rule_name,
            "AddedRule",
        )

    def test_change_filter_hides_fully_stable_rule(self):
        rule = _rule("StableRule")

        analyses = analyze_outbound_scan_change(
            _scan(
                "baseline",
                rules=(rule,),
            ),
            _scan(
                "current",
                rules=(rule,),
            ),
        )

        self.assertEqual(
            get_outbound_scan_changes(
                analyses
            ),
            (),
        )

    def test_change_filter_includes_unchanged_rule_with_context_change(
        self,
    ):
        rule = _rule("ContextRule")

        analyses = analyze_outbound_scan_change(
            _scan(
                "baseline",
                rules=(rule,),
                outbound="Block",
            ),
            _scan(
                "current",
                rules=(rule,),
                outbound="Allow",
            ),
        )

        changes = get_outbound_scan_changes(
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
