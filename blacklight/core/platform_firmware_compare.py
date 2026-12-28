from dataclasses import fields

from blacklight.models.platform_firmware import (
    PlatformFirmwareComparison,
    PlatformFirmwareSnapshot,
)


def compare_platform_firmware(
    baseline: PlatformFirmwareSnapshot,
    current: PlatformFirmwareSnapshot,
) -> PlatformFirmwareComparison:
    """Compare only pairs of known firmware observations."""

    changed_fields = []
    unavailable_fields = []

    for field_info in fields(PlatformFirmwareSnapshot):
        field_name = field_info.name

        baseline_value = getattr(baseline, field_name)
        current_value = getattr(current, field_name)

        # Missing evidence cannot establish a configuration
        # change, including Unknown versus Disabled.
        if baseline_value is None or current_value is None:
            unavailable_fields.append(field_name)
            continue

        if baseline_value != current_value:
            changed_fields.append(field_name)

    return PlatformFirmwareComparison(
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
        unavailable_fields=tuple(unavailable_fields),
    )
