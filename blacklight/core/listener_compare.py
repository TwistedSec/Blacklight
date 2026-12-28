from dataclasses import fields

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.network import (
    ListenerComparison,
    ListenerSnapshot,
)


_IGNORED_COMPARISON_FIELDS = {
    "local_address",
    "local_port",
    "process_id",
}


def _listener_key(
    listener: ListenerSnapshot,
) -> tuple[str, int]:
    return (
        listener.local_address.casefold(),
        listener.local_port,
    )


def _index_listeners(
    listeners: tuple[ListenerSnapshot, ...],
) -> dict[tuple[str, int], ListenerSnapshot]:
    indexed = {}

    for listener in listeners:
        key = _listener_key(listener)

        if key in indexed:
            raise ValueError(
                "Duplicate TCP listener identity "
                f"{listener.local_address}:"
                f"{listener.local_port}."
            )

        indexed[key] = listener

    return indexed


def compare_listener(
    baseline: ListenerSnapshot,
    current: ListenerSnapshot,
) -> ListenerComparison:
    if _listener_key(baseline) != _listener_key(current):
        raise ValueError(
            "Listener endpoints must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(ListenerSnapshot):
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

        if field_name == "process_path":
            if (
                isinstance(baseline_value, str)
                and isinstance(current_value, str)
                and (
                    baseline_value.casefold()
                    == current_value.casefold()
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

    return ListenerComparison(
        status=status,
        local_address=current.local_address,
        local_port=current.local_port,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_listener_sets(
    baseline_listeners: tuple[
        ListenerSnapshot,
        ...
    ],
    current_listeners: tuple[
        ListenerSnapshot,
        ...
    ],
) -> tuple[ListenerComparison, ...]:
    baseline_by_key = _index_listeners(
        baseline_listeners
    )
    current_by_key = _index_listeners(
        current_listeners
    )

    results = []

    all_keys = sorted(
        set(baseline_by_key)
        | set(current_by_key)
    )

    for key in all_keys:
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None and current is not None:
            results.append(
                ListenerComparison(
                    status=ComparisonStatus.ADDED,
                    local_address=current.local_address,
                    local_port=current.local_port,
                    baseline=None,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                ListenerComparison(
                    status=ComparisonStatus.REMOVED,
                    local_address=baseline.local_address,
                    local_port=baseline.local_port,
                    baseline=baseline,
                    current=None,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_listener(
                    baseline,
                    current,
                )
            )

    return tuple(results)
