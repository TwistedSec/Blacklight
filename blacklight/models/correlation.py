from dataclasses import dataclass, field
from enum import Enum

from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import ListenerSnapshot


class ListenerAssessment(str, Enum):
    NOT_EVALUATED = "NotEvaluated"
    NO_MATCH = "NoMatch"
    UNRESOLVED = "Unresolved"
    LIMITED = "Limited"
    BROAD = "Broad"


@dataclass(frozen=True)
class ListenerFirewallCorrelation:
    listener: ListenerSnapshot

    condition_matched_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )
    broad_scope_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )
    strong_process_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )
    unresolved_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )



@dataclass(frozen=True)
class ListenerCorrelationSummary:
    network_exposed: int = 0
    loopback: int = 0

    broad: int = 0
    limited: int = 0
    unresolved: int = 0
    no_match: int = 0

    strong_process: int = 0

    @property
    def total_listeners(self) -> int:
        return self.network_exposed + self.loopback
