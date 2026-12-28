from datetime import datetime


def is_reversed_comparison_order(
    baseline_completed_at: str,
    current_completed_at: str,
) -> bool:
    """Return True only when the baseline is demonstrably newer."""

    try:
        baseline = datetime.fromisoformat(
            baseline_completed_at
        )
        current = datetime.fromisoformat(
            current_completed_at
        )
    except (TypeError, ValueError):
        return False

    if (
        baseline.tzinfo is None
        or current.tzinfo is None
        or baseline.utcoffset() is None
        or current.utcoffset() is None
    ):
        return False

    return baseline > current
