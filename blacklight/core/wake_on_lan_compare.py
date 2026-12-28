from blacklight.models.wake_on_lan import (
    WakeOnLanAdapterComparison,
    WakeOnLanAdapterSnapshot,
    WakeOnLanSetComparison,
)

_SETTINGS = (
    "wake_on_magic_packet",
    "wake_on_pattern",
)


class DuplicateWakeOnLanGuidError(ValueError):
    """An adapter set contains ambiguous GUID identities."""


def _guid_index(
    adapters: tuple[WakeOnLanAdapterSnapshot, ...],
) -> dict[str, WakeOnLanAdapterSnapshot]:
    """Index only adapters with an unambiguous stable GUID."""

    indexed = {}

    for adapter in adapters:
        guid = adapter.interface_guid

        # Missing identity must not trigger guessed matches.
        if guid is None or not guid.strip():
            continue

        key = guid.strip().casefold()

        if key in indexed:
            raise DuplicateWakeOnLanGuidError(
                "Duplicate Wake-on-LAN adapter GUID."
            )

        indexed[key] = adapter

    return indexed


def compare_wake_on_lan_adapter_sets(
    baseline: tuple[WakeOnLanAdapterSnapshot, ...],
    current: tuple[WakeOnLanAdapterSnapshot, ...],
) -> WakeOnLanSetComparison:
    """Compare matched adapters without inventing changes."""

    baseline_index = _guid_index(baseline)
    current_index = _guid_index(current)

    comparisons = []

    # Preserve baseline order for deterministic reporting.
    for adapter in baseline:
        guid = adapter.interface_guid

        if guid is None or not guid.strip():
            continue

        key = guid.strip().casefold()
        current_adapter = current_index.get(key)

        if current_adapter is None:
            continue

        changed = []
        unavailable = []

        query_failed = (
            adapter.power_management_query_status == "Failed"
            or current_adapter.power_management_query_status
            == "Failed"
        )

        for field_name in _SETTINGS:
            before = getattr(adapter, field_name)
            after = getattr(current_adapter, field_name)

            # A failed query or missing observation cannot
            # establish a configuration change.
            if query_failed or before is None or after is None:
                unavailable.append(field_name)
                continue

            if before != after:
                changed.append(field_name)

        # Adapter aliases and query statuses are evidence,
        # but neither is a wake-configuration setting.
        comparisons.append(
            WakeOnLanAdapterComparison(
                baseline=adapter,
                current=current_adapter,
                changed_fields=tuple(changed),
                unavailable_fields=tuple(unavailable),
            )
        )

    def unmatched(
        adapters: tuple[WakeOnLanAdapterSnapshot, ...],
        other_index: dict[str, WakeOnLanAdapterSnapshot],
    ) -> tuple[WakeOnLanAdapterSnapshot, ...]:
        result = []

        for adapter in adapters:
            guid = adapter.interface_guid

            if (
                guid is None
                or not guid.strip()
                or guid.strip().casefold() not in other_index
            ):
                result.append(adapter)

        return tuple(result)

    # Unmatched records are retained as evidence, not
    # automatically classified as added or removed hardware.
    return WakeOnLanSetComparison(
        adapter_comparisons=tuple(comparisons),
        unmatched_baseline=unmatched(baseline, current_index),
        unmatched_current=unmatched(current, baseline_index),
    )
