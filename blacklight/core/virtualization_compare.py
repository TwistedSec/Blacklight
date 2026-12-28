from blacklight.models.virtualization import (
    VirtualizationComparison,
    VirtualizationSnapshot,
)

# Associate each observed value with its Windows CIM source.
# Query statuses are diagnostics, not security configuration.
_OBSERVATIONS = (
    ("hypervisor_present", "computer_system_query_status"),
    ("virtualization_firmware_enabled", "processor_query_status"),
    ("vm_monitor_mode_extensions", "processor_query_status"),
    ("vbs_status", "device_guard_query_status"),
)


def compare_virtualization(
    baseline: VirtualizationSnapshot,
    current: VirtualizationSnapshot,
) -> VirtualizationComparison:
    """Compare known observations without inferring missing states."""

    changed_fields = []
    unavailable_fields = []

    for field_name, query_field in _OBSERVATIONS:
        baseline_value = getattr(baseline, field_name)
        current_value = getattr(current, field_name)

        # A failed source query cannot establish a change.
        # Missing query-status metadata from older scans
        # does not invalidate an otherwise known value.
        query_failed = (
            getattr(baseline, query_field) == "Failed"
            or getattr(current, query_field) == "Failed"
        )

        if (
            query_failed
            or baseline_value is None
            or current_value is None
        ):
            unavailable_fields.append(field_name)
            continue

        if baseline_value != current_value:
            changed_fields.append(field_name)

    return VirtualizationComparison(
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
        unavailable_fields=tuple(unavailable_fields),
    )
