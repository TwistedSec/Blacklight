from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingComparison,
    WmiEventBindingSnapshot,
    WmiEventConsumerComparison,
    WmiEventConsumerSnapshot,
    WmiEventFilterComparison,
    WmiEventFilterSnapshot,
)


def _filter_identity(
    item: WmiEventFilterSnapshot,
) -> tuple[str, str]:
    return (
        item.subscription_namespace.casefold(),
        item.name.casefold(),
    )


def _consumer_identity(
    item: WmiEventConsumerSnapshot,
) -> tuple[str, str, str]:
    return (
        item.subscription_namespace.casefold(),
        item.consumer_class.casefold(),
        item.name.casefold(),
    )


def _binding_identity(
    item: WmiEventBindingSnapshot,
) -> tuple[str, str, str]:
    return (
        item.subscription_namespace.casefold(),
        item.filter_reference.casefold(),
        item.consumer_reference.casefold(),
    )


def _canonical_properties(
    properties: tuple[
        WmiConsumerPropertySnapshot,
        ...
    ],
) -> tuple[
    tuple[str, str, str],
    ...
]:
    return tuple(
        sorted(
            (
                (
                    item.name.casefold(),
                    item.value,
                    item.value_type.casefold(),
                )
                for item in properties
            ),
            key=lambda item: item[0],
        )
    )


def _index_filters(
    items: tuple[
        WmiEventFilterSnapshot,
        ...
    ],
) -> dict[
    tuple[str, str],
    WmiEventFilterSnapshot,
]:
    indexed = {}

    for item in items:
        key = _filter_identity(item)

        if key in indexed:
            raise ValueError(
                "Duplicate WMI event filter identity: "
                f"{item.name}."
            )

        indexed[key] = item

    return indexed


def _index_consumers(
    items: tuple[
        WmiEventConsumerSnapshot,
        ...
    ],
) -> dict[
    tuple[str, str, str],
    WmiEventConsumerSnapshot,
]:
    indexed = {}

    for item in items:
        key = _consumer_identity(item)

        if key in indexed:
            raise ValueError(
                "Duplicate WMI event consumer identity: "
                f"{item.consumer_class}: {item.name}."
            )

        indexed[key] = item

    return indexed


def _index_bindings(
    items: tuple[
        WmiEventBindingSnapshot,
        ...
    ],
) -> dict[
    tuple[str, str, str],
    WmiEventBindingSnapshot,
]:
    indexed = {}

    for item in items:
        key = _binding_identity(item)

        if key in indexed:
            raise ValueError(
                "Duplicate WMI event binding identity."
            )

        indexed[key] = item

    return indexed


def compare_wmi_event_filter(
    baseline: WmiEventFilterSnapshot,
    current: WmiEventFilterSnapshot,
) -> WmiEventFilterComparison:
    if (
        _filter_identity(baseline)
        != _filter_identity(current)
    ):
        raise ValueError(
            "WMI event filter identities must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        WmiEventFilterSnapshot
    ):
        field_name = field_info.name

        if field_name in {
            "subscription_namespace",
            "name",
        }:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return WmiEventFilterComparison(
        status=status,
        subscription_namespace=(
            current.subscription_namespace
        ),
        name=current.name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_wmi_event_consumer(
    baseline: WmiEventConsumerSnapshot,
    current: WmiEventConsumerSnapshot,
) -> WmiEventConsumerComparison:
    if (
        _consumer_identity(baseline)
        != _consumer_identity(current)
    ):
        raise ValueError(
            "WMI event consumer identities must match "
            "for direct comparison."
        )

    changed_fields = []

    if baseline.creator_sid != current.creator_sid:
        changed_fields.append("creator_sid")

    if (
        _canonical_properties(baseline.properties)
        != _canonical_properties(current.properties)
    ):
        changed_fields.append("properties")

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return WmiEventConsumerComparison(
        status=status,
        subscription_namespace=(
            current.subscription_namespace
        ),
        consumer_class=current.consumer_class,
        name=current.name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_wmi_event_binding(
    baseline: WmiEventBindingSnapshot,
    current: WmiEventBindingSnapshot,
) -> WmiEventBindingComparison:
    if (
        _binding_identity(baseline)
        != _binding_identity(current)
    ):
        raise ValueError(
            "WMI event binding identities must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        WmiEventBindingSnapshot
    ):
        field_name = field_info.name

        if field_name in {
            "subscription_namespace",
            "filter_reference",
            "consumer_reference",
        }:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return WmiEventBindingComparison(
        status=status,
        subscription_namespace=(
            current.subscription_namespace
        ),
        filter_reference=current.filter_reference,
        consumer_reference=current.consumer_reference,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_wmi_event_filter_sets(
    baseline_items: tuple[
        WmiEventFilterSnapshot,
        ...
    ],
    current_items: tuple[
        WmiEventFilterSnapshot,
        ...
    ],
) -> tuple[
    WmiEventFilterComparison,
    ...
]:
    baseline_by_key = _index_filters(
        baseline_items
    )
    current_by_key = _index_filters(
        current_items
    )

    results = []

    for key in sorted(
        set(baseline_by_key)
        | set(current_by_key)
    ):
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None:
            results.append(
                WmiEventFilterComparison(
                    status=ComparisonStatus.ADDED,
                    subscription_namespace=(
                        current.subscription_namespace
                    ),
                    name=current.name,
                    current=current,
                )
            )
        elif current is None:
            results.append(
                WmiEventFilterComparison(
                    status=ComparisonStatus.REMOVED,
                    subscription_namespace=(
                        baseline.subscription_namespace
                    ),
                    name=baseline.name,
                    baseline=baseline,
                )
            )
        else:
            results.append(
                compare_wmi_event_filter(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def compare_wmi_event_consumer_sets(
    baseline_items: tuple[
        WmiEventConsumerSnapshot,
        ...
    ],
    current_items: tuple[
        WmiEventConsumerSnapshot,
        ...
    ],
) -> tuple[
    WmiEventConsumerComparison,
    ...
]:
    baseline_by_key = _index_consumers(
        baseline_items
    )
    current_by_key = _index_consumers(
        current_items
    )

    results = []

    for key in sorted(
        set(baseline_by_key)
        | set(current_by_key)
    ):
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None:
            results.append(
                WmiEventConsumerComparison(
                    status=ComparisonStatus.ADDED,
                    subscription_namespace=(
                        current.subscription_namespace
                    ),
                    consumer_class=(
                        current.consumer_class
                    ),
                    name=current.name,
                    current=current,
                )
            )
        elif current is None:
            results.append(
                WmiEventConsumerComparison(
                    status=ComparisonStatus.REMOVED,
                    subscription_namespace=(
                        baseline.subscription_namespace
                    ),
                    consumer_class=(
                        baseline.consumer_class
                    ),
                    name=baseline.name,
                    baseline=baseline,
                )
            )
        else:
            results.append(
                compare_wmi_event_consumer(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def compare_wmi_event_binding_sets(
    baseline_items: tuple[
        WmiEventBindingSnapshot,
        ...
    ],
    current_items: tuple[
        WmiEventBindingSnapshot,
        ...
    ],
) -> tuple[
    WmiEventBindingComparison,
    ...
]:
    baseline_by_key = _index_bindings(
        baseline_items
    )
    current_by_key = _index_bindings(
        current_items
    )

    results = []

    for key in sorted(
        set(baseline_by_key)
        | set(current_by_key)
    ):
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None:
            results.append(
                WmiEventBindingComparison(
                    status=ComparisonStatus.ADDED,
                    subscription_namespace=(
                        current.subscription_namespace
                    ),
                    filter_reference=(
                        current.filter_reference
                    ),
                    consumer_reference=(
                        current.consumer_reference
                    ),
                    current=current,
                )
            )
        elif current is None:
            results.append(
                WmiEventBindingComparison(
                    status=ComparisonStatus.REMOVED,
                    subscription_namespace=(
                        baseline.subscription_namespace
                    ),
                    filter_reference=(
                        baseline.filter_reference
                    ),
                    consumer_reference=(
                        baseline.consumer_reference
                    ),
                    baseline=baseline,
                )
            )
        else:
            results.append(
                compare_wmi_event_binding(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def get_wmi_event_filter_changes(
    comparisons: tuple[
        WmiEventFilterComparison,
        ...
    ],
) -> tuple[
    WmiEventFilterComparison,
    ...
]:
    return tuple(
        item
        for item in comparisons
        if item.status
        != ComparisonStatus.UNCHANGED
    )


def get_wmi_event_consumer_changes(
    comparisons: tuple[
        WmiEventConsumerComparison,
        ...
    ],
) -> tuple[
    WmiEventConsumerComparison,
    ...
]:
    return tuple(
        item
        for item in comparisons
        if item.status
        != ComparisonStatus.UNCHANGED
    )


def get_wmi_event_binding_changes(
    comparisons: tuple[
        WmiEventBindingComparison,
        ...
    ],
) -> tuple[
    WmiEventBindingComparison,
    ...
]:
    return tuple(
        item
        for item in comparisons
        if item.status
        != ComparisonStatus.UNCHANGED
    )
