from dataclasses import dataclass
from enum import Enum

from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.models.firewall import FirewallRuleSnapshot


class InboundPolicyRelationship(str, Enum):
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
class InboundRuleContextRelationship:
    profile_name: str
    firewall_enabled: bool
    default_inbound_action: str | None
    rule_action: str
    relationship: InboundPolicyRelationship


def inbound_policy_relationship(
    rule: FirewallRuleSnapshot,
    context: InboundPolicyContext,
) -> InboundRuleContextRelationship:
    if rule.direction.casefold() != "inbound":
        raise ValueError(
            "Inbound policy relationship requires "
            "an inbound firewall rule."
        )

    if context.active is not True:
        raise ValueError(
            "Inbound policy relationship requires "
            "an active firewall profile context."
        )

    rule_action = rule.action.strip()

    default_action = (
        context.default_inbound_action.strip()
        if context.default_inbound_action
        else None
    )

    if not context.enabled:
        relationship = (
            InboundPolicyRelationship.FIREWALL_DISABLED
        )
    elif (
        rule_action.casefold() == "allow"
        and default_action is not None
        and default_action.casefold() == "allow"
    ):
        relationship = (
            InboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_ALLOW
        )
    elif (
        rule_action.casefold() == "allow"
        and default_action is not None
        and default_action.casefold() == "block"
    ):
        relationship = (
            InboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_BLOCK
        )
    elif (
        rule_action.casefold() == "block"
        and default_action is not None
        and default_action.casefold() == "allow"
    ):
        relationship = (
            InboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_ALLOW
        )
    elif (
        rule_action.casefold() == "block"
        and default_action is not None
        and default_action.casefold() == "block"
    ):
        relationship = (
            InboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_BLOCK
        )
    else:
        relationship = (
            InboundPolicyRelationship.UNKNOWN
        )

    return InboundRuleContextRelationship(
        profile_name=context.profile_name,
        firewall_enabled=context.enabled,
        default_inbound_action=(
            context.default_inbound_action
        ),
        rule_action=rule.action,
        relationship=relationship,
    )
