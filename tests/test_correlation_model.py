import unittest

from blacklight.models.correlation import ListenerFirewallCorrelation
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


class ListenerFirewallCorrelationTests(unittest.TestCase):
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
    def _rule(name):
        return FirewallRuleSnapshot(
            rule_name=name,
            display_name=name,
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

    def test_correlation_stores_listener(self):
        listener = self._listener()

        correlation = ListenerFirewallCorrelation(
            listener=listener,
        )

        self.assertEqual(correlation.listener, listener)

    def test_rule_collections_default_to_empty(self):
        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
        )

        self.assertEqual(correlation.condition_matched_rules, ())
        self.assertEqual(correlation.broad_scope_rules, ())
        self.assertEqual(correlation.strong_process_rules, ())
        self.assertEqual(correlation.unresolved_rules, ())

    def test_correlation_stores_rule_evidence(self):
        matched = self._rule("MatchedRule")
        broad = self._rule("BroadRule")
        strong = self._rule("StrongRule")
        unresolved = self._rule("UnresolvedRule")

        correlation = ListenerFirewallCorrelation(
            listener=self._listener(),
            condition_matched_rules=(matched,),
            broad_scope_rules=(broad,),
            strong_process_rules=(strong,),
            unresolved_rules=(unresolved,),
        )

        self.assertEqual(
            correlation.condition_matched_rules,
            (matched,),
        )
        self.assertEqual(
            correlation.broad_scope_rules,
            (broad,),
        )
        self.assertEqual(
            correlation.strong_process_rules,
            (strong,),
        )
        self.assertEqual(
            correlation.unresolved_rules,
            (unresolved,),
        )


if __name__ == "__main__":
    unittest.main()


class ListenerCorrelationSummaryTests(unittest.TestCase):
    def test_summary_defaults_to_zero(self):
        from blacklight.models.correlation import ListenerCorrelationSummary

        summary = ListenerCorrelationSummary()

        self.assertEqual(summary.network_exposed, 0)
        self.assertEqual(summary.loopback, 0)
        self.assertEqual(summary.broad, 0)
        self.assertEqual(summary.limited, 0)
        self.assertEqual(summary.unresolved, 0)
        self.assertEqual(summary.no_match, 0)
        self.assertEqual(summary.strong_process, 0)
        self.assertEqual(summary.total_listeners, 0)

    def test_total_listeners_combines_network_and_loopback(self):
        from blacklight.models.correlation import ListenerCorrelationSummary

        summary = ListenerCorrelationSummary(
            network_exposed=7,
            loopback=3,
        )

        self.assertEqual(summary.total_listeners, 10)
