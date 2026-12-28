from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)
from blacklight.models.service import (
    ServiceComparison,
    ServiceSnapshot,
)


_PER_USER_SERVICE_FLAG = 64

_HEX_DIGITS = frozenset(
    "0123456789abcdef"
)

_IGNORED_COMPARISON_FIELDS = {
    "service_name",
    "process_id",
}


def _service_key(
    service: ServiceSnapshot,
) -> str:
    return service.service_name.casefold()


def _is_per_user_service(
    service: ServiceSnapshot,
) -> bool:
    value = service.service_type_value

    return (
        value is not None
        and (
            value
            & _PER_USER_SERVICE_FLAG
        )
        == _PER_USER_SERVICE_FLAG
    )


def _split_luid_suffix(
    value: str,
) -> tuple[str, str] | None:
    if "_" not in value:
        return None

    base, suffix = value.rsplit("_", 1)

    if not base or not suffix:
        return None

    normalized_suffix = suffix.casefold()

    if not all(
        character in _HEX_DIGITS
        for character in normalized_suffix
    ):
        return None

    return (
        base,
        suffix,
    )


def _per_user_base_name(
    service: ServiceSnapshot,
) -> str | None:
    type_value = service.service_type_value

    if (
        type_value is not None
        and not _is_per_user_service(service)
    ):
        return None

    parsed = _split_luid_suffix(
        service.service_name
    )

    if parsed is None:
        return None

    base, _ = parsed

    return base.casefold()


def _index_services(
    services: tuple[ServiceSnapshot, ...],
) -> dict[str, ServiceSnapshot]:
    indexed = {}

    for service in services:
        key = _service_key(service)

        if key in indexed:
            raise ValueError(
                "Duplicate service identity: "
                f"{service.service_name}."
            )

        indexed[key] = service

    return indexed


def _compare_service_values(
    baseline: ServiceSnapshot,
    current: ServiceSnapshot,
    *,
    logical_per_user_pair: bool,
) -> ServiceComparison:
    changed_fields = []

    for field_info in fields(ServiceSnapshot):
        field_name = field_info.name

        if field_name in _IGNORED_COMPARISON_FIELDS:
            continue

        baseline_value = getattr(
            baseline,
            field_name,
        )
        current_value = getattr(
            current,
            field_name,
        )

        if field_name == "service_type_value":
            if (
                baseline_value is None
                or current_value is None
            ):
                continue

        if (
            field_name == "display_name"
            and logical_per_user_pair
            and (
                _service_key(baseline)
                != _service_key(current)
            )
        ):
            continue

        if baseline_value != current_value:
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return ServiceComparison(
        status=status,
        service_name=current.service_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_service(
    baseline: ServiceSnapshot,
    current: ServiceSnapshot,
) -> ServiceComparison:
    if _service_key(baseline) != _service_key(current):
        raise ValueError(
            "Service names must match "
            "for direct comparison."
        )

    return _compare_service_values(
        baseline,
        current,
        logical_per_user_pair=(
            _is_per_user_service(baseline)
            or _is_per_user_service(current)
        ),
    )


def _find_per_user_pairs(
    baseline_by_name: dict[
        str,
        ServiceSnapshot,
    ],
    current_by_name: dict[
        str,
        ServiceSnapshot,
    ],
) -> tuple[
    tuple[
        str,
        str,
        ServiceSnapshot,
        ServiceSnapshot,
    ],
    ...
]:
    baseline_by_base = {}
    current_by_base = {}

    for key, service in baseline_by_name.items():
        base = _per_user_base_name(service)

        if base is None:
            continue

        baseline_by_base.setdefault(
            base,
            [],
        ).append(
            (
                key,
                service,
            )
        )

    for key, service in current_by_name.items():
        base = _per_user_base_name(service)

        if base is None:
            continue

        current_by_base.setdefault(
            base,
            [],
        ).append(
            (
                key,
                service,
            )
        )

    pairs = []

    for base in sorted(
        set(baseline_by_base)
        & set(current_by_base)
    ):
        baseline_group = baseline_by_base[base]
        current_group = current_by_base[base]

        # Multiple instances would be ambiguous.
        # Blacklight does not guess which user
        # instance corresponds to which.
        if (
            len(baseline_group) != 1
            or len(current_group) != 1
        ):
            continue

        baseline_key, baseline = (
            baseline_group[0]
        )
        current_key, current = (
            current_group[0]
        )

        # At least one side must contain actual
        # Windows per-user service evidence.
        if not (
            _is_per_user_service(baseline)
            or _is_per_user_service(current)
        ):
            continue

        pairs.append(
            (
                baseline_key,
                current_key,
                baseline,
                current,
            )
        )

    return tuple(pairs)


def compare_service_sets(
    baseline_services: tuple[
        ServiceSnapshot,
        ...
    ],
    current_services: tuple[
        ServiceSnapshot,
        ...
    ],
) -> tuple[ServiceComparison, ...]:
    baseline_by_name = _index_services(
        baseline_services
    )
    current_by_name = _index_services(
        current_services
    )

    results = []

    exact_names = sorted(
        set(baseline_by_name)
        & set(current_by_name)
    )

    for key in exact_names:
        results.append(
            compare_service(
                baseline_by_name[key],
                current_by_name[key],
            )
        )

    unmatched_baseline = {
        key: service
        for key, service
        in baseline_by_name.items()
        if key not in exact_names
    }

    unmatched_current = {
        key: service
        for key, service
        in current_by_name.items()
        if key not in exact_names
    }

    for (
        baseline_key,
        current_key,
        baseline,
        current,
    ) in _find_per_user_pairs(
        unmatched_baseline,
        unmatched_current,
    ):
        results.append(
            _compare_service_values(
                baseline,
                current,
                logical_per_user_pair=True,
            )
        )

        del unmatched_baseline[
            baseline_key
        ]
        del unmatched_current[
            current_key
        ]

    for key in sorted(unmatched_baseline):
        baseline = unmatched_baseline[key]

        results.append(
            ServiceComparison(
                status=ComparisonStatus.REMOVED,
                service_name=(
                    baseline.service_name
                ),
                baseline=baseline,
                current=None,
            )
        )

    for key in sorted(unmatched_current):
        current = unmatched_current[key]

        results.append(
            ServiceComparison(
                status=ComparisonStatus.ADDED,
                service_name=current.service_name,
                baseline=None,
                current=current,
            )
        )

    return tuple(
        sorted(
            results,
            key=lambda item: (
                item.service_name.casefold()
            ),
        )
    )


def summarize_service_comparisons(
    comparisons: tuple[
        ServiceComparison,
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
                "Unsupported service comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_service_changes(
    comparisons: tuple[
        ServiceComparison,
        ...
    ],
) -> tuple[ServiceComparison, ...]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )
