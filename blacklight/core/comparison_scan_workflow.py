from pathlib import Path

from blacklight.core.baseline_lifecycle import (
    validate_baseline_scan,
)
from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.evidence_scan_workflow import (
    run_evidence_scan,
)
from blacklight.models.report_context import (
    ReportContext,
)
from blacklight.storage.baseline_file import (
    load_baseline_record,
)
from blacklight.storage.scan_file import (
    load_scan,
)


def run_comparison_scan(
    baseline_directory: str | Path,
    report_context: ReportContext,
    *,
    progress_callback=None,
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

    return run_comparison_scan_from_loaded_baseline(
        loaded_baseline,
        report_context,
        progress_callback=progress_callback,
    )


def run_comparison_scan_from_loaded_baseline(
    loaded_baseline: LoadedComparisonBaseline,
    report_context: ReportContext,
    *,
    progress_callback=None,
) -> ComparisonResult:
    # The technician has already reviewed this validated baseline in
    # the setup workspace. Use that exact observation rather than
    # reloading files that could have changed since review.
    baseline_record = (
        loaded_baseline.baseline_record
    )
    baseline = loaded_baseline.baseline

    evidence_result = run_evidence_scan(
        report_context,
        progress_callback=progress_callback,
    )
    current = evidence_result.scan

    comparison = build_comparison_workflow_state(
        baseline,
        current,
    )

    return ComparisonResult(
        baseline_record=baseline_record,
        baseline=baseline,
        current=current,
        comparison=comparison,
        report_context=report_context,
    )
