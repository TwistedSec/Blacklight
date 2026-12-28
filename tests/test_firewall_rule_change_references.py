import unittest

from blacklight.core.change_reference import (
    FIREWALL_RULE_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="bl-machine-test",
        hostname="TEST-PC",
        started_at="2026-10-05T20:00:00-04:00",
        completed_at="2026-10-05T20:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _rule(
    *,
    remote_addresses=("LocalSubnet",),
):
    return FirewallRuleSnapshot(
        rule_name="WebRule",
        display_name="Web Rule",
        direction="Inbound",
        action="Allow",
        enabled=True,
        profiles=("Public",),
        protocol="TCP",
        local_ports=("8080",),
        remote_addresses=remote_addresses,
    )


def _scan(scan_id, rule):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        firewall_rules=(rule,),
    )


class FirewallRuleChangeReferenceTests(
    unittest.TestCase
):
    def test_modified_rule_creates_one_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
            _rule(
                remote_addresses=("LocalSubnet",),
            ),
        )

        current = _scan(
            "current",
            _rule(
                remote_addresses=("Any",),
            ),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.firewall_rules,
            (
                ChangeReference(
                    category=FIREWALL_RULE_CATEGORY,
                    identity=("webrule",),
                ),
            ),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            1,
        )


    def test_failed_rule_collection_only_makes_rules_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="firewall_rules",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline"),
            firewall_rules=(_rule(),),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            firewall_rules=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.firewall_rules
        )

        self.assertEqual(
            references.firewall_profiles,
            (),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        channels = {
            channel.name: channel
            for channel in state.channels
        }

        self.assertFalse(
            channels["firewall_rules"].available
        )

        self.assertTrue(
            channels["firewall_profiles"].available
        )


if __name__ == "__main__":
    unittest.main()
