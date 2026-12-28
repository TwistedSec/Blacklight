from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationComparison,
    RdpConfigurationSnapshot,
)


def compare_rdp_configuration(
    baseline: RdpConfigurationSnapshot,
    current: RdpConfigurationSnapshot,
) -> RdpConfigurationComparison:
    changed_fields = []

    for field_info in fields(
        RdpConfigurationSnapshot
    ):
        field_name = field_info.name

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

    return RdpConfigurationComparison(
        status=status,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def get_rdp_configuration_change(
    comparison: RdpConfigurationComparison,
) -> RdpConfigurationComparison | None:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return None

    return comparison
