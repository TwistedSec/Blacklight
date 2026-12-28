from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.network import (
    NetworkConnectionProfileComparison,
    NetworkConnectionProfileSnapshot,
)


_IGNORED_COMPARISON_FIELDS = {
    "interface_alias",
    "interface_index",
}


def compare_network_connection_profile(
    baseline: NetworkConnectionProfileSnapshot,
    current: NetworkConnectionProfileSnapshot,
) -> NetworkConnectionProfileComparison:
    if (
        baseline.interface_index
        != current.interface_index
        or baseline.interface_alias.casefold()
        != current.interface_alias.casefold()
    ):
        raise ValueError(
            "Network connection profiles must "
            "refer to the same interface for "
            "direct comparison."
        )

    changed_fields: list[str] = []

    for field_info in fields(
        NetworkConnectionProfileSnapshot
    ):
        field_name = field_info.name

        if field_name in _IGNORED_COMPARISON_FIELDS:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(
                field_name
            )

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return NetworkConnectionProfileComparison(
        status=status,
        interface_alias=current.interface_alias,
        interface_index=current.interface_index,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def _profile_identity(
    profile: NetworkConnectionProfileSnapshot,
) -> tuple[int, str]:
    return (
        profile.interface_index,
        profile.interface_alias.casefold(),
    )


def compare_network_connection_profile_sets(
    baseline_profiles: tuple[
        NetworkConnectionProfileSnapshot,
        ...
    ],
    current_profiles: tuple[
        NetworkConnectionProfileSnapshot,
        ...
    ],
) -> tuple[
    NetworkConnectionProfileComparison,
    ...
]:
    baseline_by_identity = {
        _profile_identity(profile): profile
        for profile in baseline_profiles
    }
    current_by_identity = {
        _profile_identity(profile): profile
        for profile in current_profiles
    }

    results: list[
        NetworkConnectionProfileComparison
    ] = []

    all_identities = sorted(
        set(baseline_by_identity)
        | set(current_by_identity)
    )

    for identity in all_identities:
        baseline = baseline_by_identity.get(
            identity
        )
        current = current_by_identity.get(
            identity
        )

        if baseline is None and current is not None:
            results.append(
                NetworkConnectionProfileComparison(
                    status=ComparisonStatus.ADDED,
                    interface_alias=(
                        current.interface_alias
                    ),
                    interface_index=(
                        current.interface_index
                    ),
                    baseline=None,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                NetworkConnectionProfileComparison(
                    status=ComparisonStatus.REMOVED,
                    interface_alias=(
                        baseline.interface_alias
                    ),
                    interface_index=(
                        baseline.interface_index
                    ),
                    baseline=baseline,
                    current=None,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_network_connection_profile(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def get_network_connection_profile_changes(
    comparisons: tuple[
        NetworkConnectionProfileComparison,
        ...
    ],
) -> tuple[
    NetworkConnectionProfileComparison,
    ...
]:
    changes = []

    for comparison in comparisons:
        if comparison.status in {
            ComparisonStatus.ADDED,
            ComparisonStatus.REMOVED,
            ComparisonStatus.MODIFIED,
        }:
            changes.append(
                comparison
            )
            continue

        if comparison.status == ComparisonStatus.UNCHANGED:
            continue

        raise ValueError(
            "Unsupported network connection profile "
            "comparison status: "
            f"{comparison.status.value}"
        )

    return tuple(changes)
