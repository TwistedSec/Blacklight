from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from blacklight.core.baseline_lifecycle import (
    create_baseline_record,
)
from blacklight.core.scan_runner import (
    run_scan,
)
from blacklight.models.baseline import (
    BaselineRecord,
)
from blacklight.models.report_context import (
    ReportContext,
)
from blacklight.models.scan import (
    ScanSnapshot,
)


@dataclass(frozen=True)
class BaselineScanResult:
    """Result of a baseline scan workflow.

    Report context and baseline designation metadata
    accompany the collected scan without becoming part
    of the evidence artifact.
    """

    scan: ScanSnapshot
    baseline: BaselineRecord
    report_context: ReportContext


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat()


def run_baseline_scan(
    report_context: ReportContext,
    *,
    progress_callback=None,
    baseline_id: str | None = None,
    designated_at: str | None = None,
) -> BaselineScanResult:
    """Collect evidence and designate the scan as a baseline."""

    if progress_callback is None:
        scan = run_scan()
    else:
        scan = run_scan(
            progress_callback=progress_callback,
        )

    if baseline_id is None:
        baseline_id = str(
            uuid4()
        )

    if designated_at is None:
        designated_at = _now_iso()

    baseline = create_baseline_record(
        scan,
        baseline_id=baseline_id,
        designated_by=(
            report_context.technician_name
        ),
        designated_at=designated_at,
    )

    return BaselineScanResult(
        scan=scan,
        baseline=baseline,
        report_context=report_context,
    )
