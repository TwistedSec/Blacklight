from dataclasses import dataclass

from blacklight.core.listener_change_analysis import (
    ListenerChangeAnalysis,
    ListenerChangeCategory,
    analyze_listener_change,
)
from blacklight.core.listener_compare import (
    compare_listener_sets,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.network import (
    ListenerComparison,
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class ListenerScanChange:
    comparison: ListenerComparison
    analysis: ListenerChangeAnalysis


@dataclass(frozen=True)
class ListenerEndpointChurnGroup:
    local_address: str
    exposure: ListenerExposure

    process_name: str | None
    process_path: str | None
    process_user_sid: str | None

    services: tuple[str, ...]

    removed: tuple[
        ListenerComparison,
        ...
    ]
    added: tuple[
        ListenerComparison,
        ...
    ]


def _normalized_optional(
    value: str | None,
) -> str:
    return (
        value.casefold()
        if value is not None
        else ""
    )


def _canonical_strings(
    values: tuple[str, ...],
) -> tuple[str, ...]:
    return tuple(
        sorted(
            value.casefold()
            for value in values
        )
    )


def _has_owner_evidence(
    item: ListenerSnapshot,
) -> bool:
    return bool(
        item.process_name
        or item.process_path
        or item.process_user_sid
        or item.services
    )


def _churn_signature(
    item: ListenerSnapshot,
) -> tuple:
    return (
        item.local_address.casefold(),
        item.exposure.value.casefold(),
        _normalized_optional(
            item.process_name
        ),
        _normalized_optional(
            item.process_path
        ),
        _normalized_optional(
            item.process_user_sid
        ),
        _canonical_strings(
            item.services
        ),
        _canonical_strings(
            item.profiles
        ),
        _canonical_strings(
            item.interfaces
        ),
    )


def analyze_listener_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[
    ListenerScanChange,
    ...
]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Listener scan comparison requires "
            "scans from the same machine."
        )

    comparisons = compare_listener_sets(
        baseline.tcp_listeners,
        current.tcp_listeners,
    )

    return tuple(
        ListenerScanChange(
            comparison=comparison,
            analysis=analyze_listener_change(
                comparison
            ),
        )
        for comparison in comparisons
    )


def get_listener_meaningful_changes(
    changes: tuple[
        ListenerScanChange,
        ...
    ],
) -> tuple[
    ListenerScanChange,
    ...
]:
    return tuple(
        change
        for change in changes
        if (
            change.analysis.category
            != ListenerChangeCategory.UNCHANGED
        )
    )


def get_listener_endpoint_churn_groups(
    changes: tuple[
        ListenerScanChange,
        ...
    ],
) -> tuple[
    ListenerEndpointChurnGroup,
    ...
]:
    removed_by_signature = {}
    added_by_signature = {}

    for change in changes:
        comparison = change.comparison

        if (
            comparison.status
            == ComparisonStatus.REMOVED
            and comparison.baseline is not None
        ):
            item = comparison.baseline

            if not _has_owner_evidence(item):
                continue

            key = _churn_signature(item)

            removed_by_signature.setdefault(
                key,
                [],
            ).append(comparison)

        elif (
            comparison.status
            == ComparisonStatus.ADDED
            and comparison.current is not None
        ):
            item = comparison.current

            if not _has_owner_evidence(item):
                continue

            key = _churn_signature(item)

            added_by_signature.setdefault(
                key,
                [],
            ).append(comparison)

    groups = []

    for key in sorted(
        set(removed_by_signature)
        & set(added_by_signature)
    ):
        removed = tuple(
            sorted(
                removed_by_signature[key],
                key=lambda item: (
                    item.local_port
                ),
            )
        )

        added = tuple(
            sorted(
                added_by_signature[key],
                key=lambda item: (
                    item.local_port
                ),
            )
        )

        representative = (
            added[0].current
        )

        groups.append(
            ListenerEndpointChurnGroup(
                local_address=(
                    representative.local_address
                ),
                exposure=(
                    representative.exposure
                ),
                process_name=(
                    representative.process_name
                ),
                process_path=(
                    representative.process_path
                ),
                process_user_sid=(
                    representative.process_user_sid
                ),
                services=(
                    representative.services
                ),
                removed=removed,
                added=added,
            )
        )

    return tuple(groups)
