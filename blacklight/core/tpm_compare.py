from dataclasses import fields

from blacklight.models.tpm import TpmComparison, TpmSnapshot


def compare_tpm(
    baseline: TpmSnapshot,
    current: TpmSnapshot,
) -> TpmComparison:
    """Compare known TPM observations without changing TPM state."""

    changed_fields = []
    unavailable_fields = []

    for field_info in fields(TpmSnapshot):
        field_name = field_info.name

        baseline_value = getattr(baseline, field_name)
        current_value = getattr(current, field_name)

        # None means unknown. False and zero are valid
        # observations and must remain comparable.
        if baseline_value is None or current_value is None:
            unavailable_fields.append(field_name)
            continue

        if baseline_value != current_value:
            changed_fields.append(field_name)

    return TpmComparison(
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
        unavailable_fields=tuple(unavailable_fields),
    )
