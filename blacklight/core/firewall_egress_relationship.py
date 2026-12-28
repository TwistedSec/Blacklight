from dataclasses import dataclass
from enum import Enum

from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.models.firewall import FirewallRuleSnapshot


class OutboundPolicyRelationship(str, Enum):
    EXPLICIT_ALLOW_DEFAULT_ALLOW = (
        "Explicit Allow under Default Allow"
    )
    EXPLICIT_ALLOW_DEFAULT_BLOCK = (
        "Explicit Allow under Default Block"
    )
    EXPLICIT_BLOCK_DEFAULT_ALLOW = (
        "Explicit Block under Default Allow"
    )
    EXPLICIT_BLOCK_DEFAULT_BLOCK = (
        "Explicit Block under Default Block"
    )
    FIREWALL_DISABLED = "Firewall Disabled"
    UNKNOWN = "Unknown"


@dataclass(frozen=True)
class OutboundRuleContextRelationship:
    profile_name: str
    firewall_enabled: bool
    default_outbound_action: str | None
    rule_action: str
    relationship: OutboundPolicyRelationship


def outbound_policy_relationship(
    rule: FirewallRuleSnapshot,
    context: OutboundPolicyContext,
) -> OutboundRuleContextRelationship:
    if rule.direction.casefold() != "outbound":
        raise ValueError(
            "Outbound policy relationship requires "
            "an outbound firewall rule."
        )

    if context.active is not True:
        raise ValueError(
            "Outbound policy relationship requires "
            "an active firewall profile context."
        )

    rule_action = rule.action.strip()
    default_action = (
        context.default_outbound_action.strip()
        if context.default_outbound_action
        else None
    )

    if not context.enabled:
        relationship = (
            OutboundPolicyRelationship.FIREWALL_DISABLED
        )
    elif (
        rule_action.casefold() == "allow"
        and default_action is not None
        and default_action.casefold() == "allow"
    ):
        relationship = (
            OutboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_ALLOW
        )
    elif (
        rule_action.casefold() == "allow"
        and default_action is not None
        and default_action.casefold() == "block"
    ):
        relationship = (
            OutboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_BLOCK
        )
    elif (
        rule_action.casefold() == "block"
        and default_action is not None
        and default_action.casefold() == "allow"
    ):
        relationship = (
            OutboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_ALLOW
        )
    elif (
        rule_action.casefold() == "block"
        and default_action is not None
        and default_action.casefold() == "block"
    ):
        relationship = (
            OutboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_BLOCK
        )
    else:
        relationship = (
            OutboundPolicyRelationship.UNKNOWN
        )

    return OutboundRuleContextRelationship(
        profile_name=context.profile_name,
        firewall_enabled=context.enabled,
        default_outbound_action=(
            context.default_outbound_action
        ),
        rule_action=rule.action,
        relationship=relationship,
    )
