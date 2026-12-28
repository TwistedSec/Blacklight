import unittest

from blacklight.core.correlation import (
    classify_listener_correlation,
    correlate_listener_firewall_rules,
    evaluate_firewall_rule_for_listener,
    summarize_listener_correlations,
)
from blacklight.core.matching import MatchResult
from blacklight.models.correlation import (
    ListenerAssessment,
    ListenerFirewallCorrelation,
)
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


class FirewallRuleListenerEvaluationTests(unittest.TestCase):
    @staticmethod
    def _listener():
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4242,
            process_name="example.exe",
        )

    @staticmethod
    def _rule(**overrides):
        values = {
            "rule_name": "TestRule",
            "display_name": "Test Rule",
            "direction": "Inbound",
            "action": "Allow",
            "enabled": True,
            "protocol": "TCP",
            "local_ports": ("8080",),
        }

        values.update(overrides)

        return FirewallRuleSnapshot(**values)

    def test_matching_rule_returns_match(self):
        result = evaluate_firewall_rule_for_listener(
            self._listener(),
            self._rule(),
        )

        self.assertEqual(result, MatchResult.MATCH)

    def test_unresolved_constraint_returns_unknown(self):
        result = evaluate_firewall_rule_for_listener(
            self._listener(),
            self._rule(
                program=r"C:\Program Files\Example\example.exe",
            ),
        )

        self.assertEqual(result, MatchResult.UNKNOWN)

    def test_proven_no_match_overrides_unknown_constraint(self):
        result = evaluate_firewall_rule_for_listener(
            self._listener(),
            self._rule(
                local_ports=("9999",),
                program=r"C:\Program Files\Example\example.exe",
            ),
        )

        self.assertEqual(result, MatchResult.NO_MATCH)

    def test_non_applicable_rules_do_not_match(self):
        cases = (
            self._rule(enabled=False),
            self._rule(direction="Outbound"),
            self._rule(action="Block"),
        )

        for rule in cases:
            with self.subTest(rule=rule):
                result = evaluate_firewall_rule_for_listener(
                    self._listener(),
                    rule,
                )

                self.assertEqual(
                    result,
                    MatchResult.NO_MATCH,
                )


if __name__ == "__main__":
    unittest.main()



class ListenerFirewallCorrelationTests(unittest.TestCase):
    @staticmethod
    def _listener(
        exposure=ListenerExposure.ALL_INTERFACES,
    ):
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=exposure,
            process_id=4242,
            process_name="example.exe",
        )

    @staticmethod
    def _rule(name, **overrides):
        values = {
            "rule_name": name,
            "display_name": name,
            "direction": "Inbound",
            "action": "Allow",
            "enabled": True,
            "protocol": "TCP",
            "local_ports": ("8080",),
        }

        values.update(overrides)

        return FirewallRuleSnapshot(**values)

    def test_rules_are_sorted_into_matched_and_unresolved(self):
        matched = self._rule("MatchedRule")

        unresolved = self._rule(
            "UnresolvedRule",
            program=r"C:\Program Files\Example\example.exe",
        )

        rejected = self._rule(
            "RejectedRule",
            local_ports=("9999",),
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(),
            (
                matched,
                unresolved,
                rejected,
            ),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (matched,),
        )
        self.assertEqual(
            correlation.unresolved_rules,
            (unresolved,),
        )

    def test_loopback_listener_is_not_correlated(self):
        rule = self._rule("TestRule")

        correlation = correlate_listener_firewall_rules(
            self._listener(
                exposure=ListenerExposure.LOOPBACK_ONLY,
            ),
            (rule,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (),
        )
        self.assertEqual(
            correlation.unresolved_rules,
            (),
        )


if __name__ == "__main__":
    unittest.main()


class ListenerFirewallScopeClassificationTests(unittest.TestCase):
    @staticmethod
    def _listener():
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4242,
            process_name="example.exe",
        )

    @staticmethod
    def _rule(name, **overrides):
        values = {
            "rule_name": name,
            "display_name": name,
            "direction": "Inbound",
            "action": "Allow",
            "enabled": True,
            "protocol": "TCP",
            "local_ports": ("8080",),
        }

        values.update(overrides)

        return FirewallRuleSnapshot(**values)

    def test_only_confirmed_broad_rules_are_classified_broad(self):
        broad = self._rule(
            "BroadRule",
            remote_addresses=("Any",),
        )

        limited = self._rule(
            "LimitedRule",
            remote_addresses=("192.168.1.0/24",),
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(),
            (
                broad,
                limited,
            ),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (
                broad,
                limited,
            ),
        )
        self.assertEqual(
            correlation.broad_scope_rules,
            (broad,),
        )

    def test_unresolved_broad_rule_is_not_confirmed_broad(self):
        unresolved = self._rule(
            "UnresolvedBroadRule",
            remote_addresses=("Any",),
            program=r"C:\Program Files\Example\example.exe",
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(),
            (unresolved,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (),
        )
        self.assertEqual(
            correlation.broad_scope_rules,
            (),
        )
        self.assertEqual(
            correlation.unresolved_rules,
            (unresolved,),
        )


class StrongProcessCorrelationTests(unittest.TestCase):
    @staticmethod
    def _listener(process_path=r"C:\Program Files\Example\example.exe"):
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4242,
            process_name="example.exe",
            process_path=process_path,
        )

    @staticmethod
    def _rule(name, **overrides):
        values = {
            "rule_name": name,
            "display_name": name,
            "direction": "Inbound",
            "action": "Allow",
            "enabled": True,
            "protocol": "TCP",
            "local_ports": ("8080",),
        }

        values.update(overrides)

        return FirewallRuleSnapshot(**values)

    def test_specific_matching_program_is_strong(self):
        rule = self._rule(
            "StrongRule",
            program=r"C:\Program Files\Example\example.exe",
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(),
            (rule,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (rule,),
        )
        self.assertEqual(
            correlation.strong_process_rules,
            (rule,),
        )

    def test_generic_program_rules_are_not_strong(self):
        rules = (
            self._rule("AnyRule", program="Any"),
            self._rule("WildcardRule", program="*"),
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(),
            rules,
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            rules,
        )
        self.assertEqual(
            correlation.strong_process_rules,
            (),
        )

    def test_unresolved_program_rule_is_not_strong(self):
        rule = self._rule(
            "UnresolvedRule",
            program=r"C:\Program Files\Example\example.exe",
        )

        correlation = correlate_listener_firewall_rules(
            self._listener(process_path=None),
            (rule,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (),
        )
        self.assertEqual(
            correlation.strong_process_rules,
            (),
        )
        self.assertEqual(
            correlation.unresolved_rules,
            (rule,),
        )



class SystemProcessCorrelationTests(unittest.TestCase):
    def test_system_rule_can_match_system_listener_without_being_strong(self):
        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4,
            process_name="System",
        )

        rule = FirewallRuleSnapshot(
            rule_name="SystemRule",
            display_name="SystemRule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            program="System",
        )

        correlation = correlate_listener_firewall_rules(
            listener,
            (rule,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (rule,),
        )
        self.assertEqual(
            correlation.strong_process_rules,
            (),
        )



class ListenerAssessmentTests(unittest.TestCase):
    @staticmethod
    def _listener(
        exposure=ListenerExposure.ALL_INTERFACES,
    ):
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=exposure,
            process_id=4242,
            process_name="example.exe",
        )

    @staticmethod
    def _rule(name):
        return FirewallRuleSnapshot(
            rule_name=name,
            display_name=name,
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
        )

    def test_loopback_listener_is_not_evaluated(self):
        correlation = ListenerFirewallCorrelation(
            listener=self._listener(
                exposure=ListenerExposure.LOOPBACK_ONLY,
            ),
        )

        self.assertEqual(
            classify_listener_correlation(correlation),
            ListenerAssessment.NOT_EVALUATED,
        )

    def test_no_rule_relationship_is_no_match(self):
        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
        )

        self.assertEqual(
            classify_listener_correlation(correlation),
            ListenerAssessment.NO_MATCH,
        )

    def test_unresolved_candidates_are_unresolved(self):
        rule = self._rule("UnresolvedRule")

        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
            unresolved_rules=(rule,),
        )

        self.assertEqual(
            classify_listener_correlation(correlation),
            ListenerAssessment.UNRESOLVED,
        )

    def test_confirmed_limited_match_is_limited(self):
        rule = self._rule("LimitedRule")

        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
            condition_matched_rules=(rule,),
        )

        self.assertEqual(
            classify_listener_correlation(correlation),
            ListenerAssessment.LIMITED,
        )

    def test_confirmed_broad_match_is_broad(self):
        rule = self._rule("BroadRule")

        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
            condition_matched_rules=(rule,),
            broad_scope_rules=(rule,),
        )

        self.assertEqual(
            classify_listener_correlation(correlation),
            ListenerAssessment.BROAD,
        )



class ListenerCorrelationSummaryTests(unittest.TestCase):
    @staticmethod
    def _listener(
        port,
        exposure=ListenerExposure.ALL_INTERFACES,
    ):
        return ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=port,
            exposure=exposure,
            process_id=port,
            process_name="example.exe",
        )

    @staticmethod
    def _rule(name):
        return FirewallRuleSnapshot(
            rule_name=name,
            display_name=name,
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
        )

    def test_mixed_listener_correlations_are_summarized(self):
        broad_rule = self._rule("BroadRule")
        limited_rule = self._rule("LimitedRule")
        unresolved_rule = self._rule("UnresolvedRule")
        strong_rule = self._rule("StrongRule")

        correlations = (
            ListenerFirewallCorrelation(
                listener=self._listener(8001),
                condition_matched_rules=(broad_rule,),
                broad_scope_rules=(broad_rule,),
                strong_process_rules=(strong_rule,),
            ),
            ListenerFirewallCorrelation(
                listener=self._listener(8002),
                condition_matched_rules=(limited_rule,),
            ),
            ListenerFirewallCorrelation(
                listener=self._listener(8003),
                unresolved_rules=(unresolved_rule,),
            ),
            ListenerFirewallCorrelation(
                listener=self._listener(8004),
            ),
            ListenerFirewallCorrelation(
                listener=self._listener(
                    8005,
                    exposure=ListenerExposure.LOOPBACK_ONLY,
                ),
            ),
            ListenerFirewallCorrelation(
                listener=self._listener(
                    8006,
                    exposure=ListenerExposure.LOOPBACK_ONLY,
                ),
            ),
        )

        summary = summarize_listener_correlations(
            correlations
        )

        self.assertEqual(summary.network_exposed, 4)
        self.assertEqual(summary.loopback, 2)
        self.assertEqual(summary.broad, 1)
        self.assertEqual(summary.limited, 1)
        self.assertEqual(summary.unresolved, 1)
        self.assertEqual(summary.no_match, 1)
        self.assertEqual(summary.strong_process, 1)
        self.assertEqual(summary.total_listeners, 6)

    def test_strong_process_counts_listeners_not_rules(self):
        strong_one = self._rule("StrongRule1")
        strong_two = self._rule("StrongRule2")
        matched = self._rule("MatchedRule")

        correlation = ListenerFirewallCorrelation(
            listener=self._listener(8080),
            condition_matched_rules=(matched,),
            strong_process_rules=(
                strong_one,
                strong_two,
            ),
        )

        summary = summarize_listener_correlations(
            (correlation,)
        )

        self.assertEqual(summary.strong_process, 1)
        self.assertEqual(summary.network_exposed, 1)
