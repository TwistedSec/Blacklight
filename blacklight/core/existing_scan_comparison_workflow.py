from pathlib import Path

from blacklight.core.baseline_lifecycle import (
    validate_baseline_scan,
)
from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.comparison_persistence import (
    load_saved_comparison_review,
)
from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.storage.baseline_file import (
    load_baseline_record,
)
from blacklight.storage.scan_file import load_scan


def compare_existing_scans(
    baseline_directory: str | Path,
    current_path: str | Path,
) -> ComparisonResult:
    baseline_directory = Path(
        baseline_directory
    )

    baseline_record = load_baseline_record(
        baseline_directory
        / "baseline-record.json"
    )
    baseline = load_scan(
        baseline_directory
        / "scan.json"
    )

    validate_baseline_scan(
        baseline_record,
        baseline,
    )

    loaded_baseline = LoadedComparisonBaseline(
        baseline_directory=baseline_directory,
        baseline_record=baseline_record,
        baseline=baseline,
    )

    return compare_existing_scan_from_loaded_baseline(
        loaded_baseline,
        current_path,
    )


def compare_existing_scan_from_loaded_baseline(
    loaded_baseline: LoadedComparisonBaseline,
    current_path: str | Path,
) -> ComparisonResult:
    # The baseline has already been loaded, validated, and shown to
    # the technician. Only the second observation is loaded here so
    # the comparison cannot silently switch baseline artifacts.
    baseline_record = (
        loaded_baseline.baseline_record
    )
    baseline = loaded_baseline.baseline

    current = load_scan(
        current_path
    )

    comparison = build_comparison_workflow_state(
        baseline,
        current,
    )

    result = ComparisonResult(
        baseline_record=baseline_record,
        baseline=baseline,
        current=current,
        comparison=comparison,
    )

    review_path = (
        Path(current_path).parent
        / "review.json"
    )

    # Saved comparison folders may include technician judgment as a
    # separate sidecar. Older/plain scan artifacts remain valid when
    # no review exists, while any present review must validate against
    # these exact baseline and current observations before restoration.
    if review_path.exists():
        review = load_saved_comparison_review(
            result,
            review_path,
        )

        result = ComparisonResult(
            baseline_record=result.baseline_record,
            baseline=result.baseline,
            current=result.current,
            comparison=result.comparison,
            report_context=result.report_context,
            review=review,
        )

    return result
