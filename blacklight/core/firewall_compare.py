from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)
from blacklight.models.firewall import (
    FirewallProfileComparison,
    FirewallProfileSnapshot,
    FirewallRuleComparison,
    FirewallRuleSnapshot,
)


IGNORED_COMPARISON_FIELDS = {
    "rule_name",
}


def compare_firewall_rule(
    baseline: FirewallRuleSnapshot,
    current: FirewallRuleSnapshot,
) -> FirewallRuleComparison:
    if baseline.rule_name.lower() != current.rule_name.lower():
        raise ValueError("Firewall rule names must match for direct comparison.")

    changed_fields: list[str] = []

    for field_info in fields(FirewallRuleSnapshot):
        field_name = field_info.name

        if field_name in IGNORED_COMPARISON_FIELDS:
            continue

        baseline_value = getattr(baseline, field_name)
        current_value = getattr(current, field_name)

        if baseline_value != current_value:
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return FirewallRuleComparison(
        status=status,
        rule_name=current.rule_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_firewall_rule_sets(
    baseline_rules: tuple[FirewallRuleSnapshot, ...],
    current_rules: tuple[FirewallRuleSnapshot, ...],
) -> tuple[FirewallRuleComparison, ...]:
    baseline_by_name = {
        rule.rule_name.lower(): rule
        for rule in baseline_rules
    }

    current_by_name = {
        rule.rule_name.lower(): rule
        for rule in current_rules
    }

    results: list[FirewallRuleComparison] = []

    all_rule_names = sorted(
        set(baseline_by_name) | set(current_by_name)
    )

    for rule_name_key in all_rule_names:
        baseline = baseline_by_name.get(rule_name_key)
        current = current_by_name.get(rule_name_key)

        if baseline is None and current is not None:
            results.append(
                FirewallRuleComparison(
                    status=ComparisonStatus.ADDED,
                    rule_name=current.rule_name,
                    baseline=None,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                FirewallRuleComparison(
                    status=ComparisonStatus.REMOVED,
                    rule_name=baseline.rule_name,
                    baseline=baseline,
                    current=None,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_firewall_rule(baseline, current)
            )

    return tuple(results)



def summarize_firewall_comparisons(
    comparisons: tuple[FirewallRuleComparison, ...],
) -> ComparisonSummary:
    added = 0
    removed = 0
    modified = 0
    unchanged = 0

    for comparison in comparisons:
        if comparison.status == ComparisonStatus.ADDED:
            added += 1
        elif comparison.status == ComparisonStatus.REMOVED:
            removed += 1
        elif comparison.status == ComparisonStatus.MODIFIED:
            modified += 1
        elif comparison.status == ComparisonStatus.UNCHANGED:
            unchanged += 1
        else:
            raise ValueError(
                f"Unsupported firewall comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_firewall_changes(
    comparisons: tuple[FirewallRuleComparison, ...],
) -> tuple[FirewallRuleComparison, ...]:
    changes: list[FirewallRuleComparison] = []

    for comparison in comparisons:
        if comparison.status in {
            ComparisonStatus.ADDED,
            ComparisonStatus.REMOVED,
            ComparisonStatus.MODIFIED,
        }:
            changes.append(comparison)
            continue

        if comparison.status == ComparisonStatus.UNCHANGED:
            continue

        raise ValueError(
            f"Unsupported firewall comparison status: "
            f"{comparison.status.value}"
        )

    return tuple(changes)



PROFILE_IGNORED_COMPARISON_FIELDS = {
    "profile_name",
}


def _profile_value_for_comparison(
    field_name: str,
    value,
):
    if field_name == "disabled_interface_aliases":
        return tuple(
            sorted(
                item.casefold()
                for item in value
            )
        )

    return value


def compare_firewall_profile(
    baseline: FirewallProfileSnapshot,
    current: FirewallProfileSnapshot,
) -> FirewallProfileComparison:
    if (
        baseline.profile_name.casefold()
        != current.profile_name.casefold()
    ):
        raise ValueError(
            "Firewall profile names must match "
            "for direct comparison."
        )

    changed_fields: list[str] = []

    for field_info in fields(FirewallProfileSnapshot):
        field_name = field_info.name

        if field_name in PROFILE_IGNORED_COMPARISON_FIELDS:
            continue

        baseline_value = _profile_value_for_comparison(
            field_name,
            getattr(baseline, field_name),
        )
        current_value = _profile_value_for_comparison(
            field_name,
            getattr(current, field_name),
        )

        if baseline_value != current_value:
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return FirewallProfileComparison(
        status=status,
        profile_name=current.profile_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_firewall_profile_sets(
    baseline_profiles: tuple[
        FirewallProfileSnapshot,
        ...
    ],
    current_profiles: tuple[
        FirewallProfileSnapshot,
        ...
    ],
) -> tuple[FirewallProfileComparison, ...]:
    baseline_by_name = {
        profile.profile_name.casefold(): profile
        for profile in baseline_profiles
    }

    current_by_name = {
        profile.profile_name.casefold(): profile
        for profile in current_profiles
    }

    results: list[FirewallProfileComparison] = []

    all_profile_names = sorted(
        set(baseline_by_name)
        | set(current_by_name)
    )

    for profile_name_key in all_profile_names:
        baseline = baseline_by_name.get(
            profile_name_key
        )
        current = current_by_name.get(
            profile_name_key
        )

        if baseline is None and current is not None:
            results.append(
                FirewallProfileComparison(
                    status=ComparisonStatus.ADDED,
                    profile_name=current.profile_name,
                    baseline=None,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                FirewallProfileComparison(
                    status=ComparisonStatus.REMOVED,
                    profile_name=baseline.profile_name,
                    baseline=baseline,
                    current=None,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_firewall_profile(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def summarize_firewall_profile_comparisons(
    comparisons: tuple[
        FirewallProfileComparison,
        ...
    ],
) -> ComparisonSummary:
    added = 0
    removed = 0
    modified = 0
    unchanged = 0

    for comparison in comparisons:
        if comparison.status == ComparisonStatus.ADDED:
            added += 1
        elif comparison.status == ComparisonStatus.REMOVED:
            removed += 1
        elif comparison.status == ComparisonStatus.MODIFIED:
            modified += 1
        elif comparison.status == ComparisonStatus.UNCHANGED:
            unchanged += 1
        else:
            raise ValueError(
                "Unsupported firewall profile "
                "comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_firewall_profile_changes(
    comparisons: tuple[
        FirewallProfileComparison,
        ...
    ],
) -> tuple[FirewallProfileComparison, ...]:
    changes: list[FirewallProfileComparison] = []

    for comparison in comparisons:
        if comparison.status in {
            ComparisonStatus.ADDED,
            ComparisonStatus.REMOVED,
            ComparisonStatus.MODIFIED,
        }:
            changes.append(comparison)
            continue

        if comparison.status == ComparisonStatus.UNCHANGED:
            continue

        raise ValueError(
            "Unsupported firewall profile "
            "comparison status: "
            f"{comparison.status.value}"
        )

    return tuple(changes)
