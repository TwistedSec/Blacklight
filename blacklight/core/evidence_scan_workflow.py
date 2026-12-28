from collections.abc import Callable
from dataclasses import dataclass

from blacklight.core.scan_runner import (
    ScanProgress,
    run_scan,
)
from blacklight.models.report_context import ReportContext
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class EvidenceScanResult:
    """Result of a post-compromise evidence scan workflow.

    Report context accompanies the collected scan for review and
    reporting, but remains separate from the evidence artifact.
    """

    scan: ScanSnapshot
    report_context: ReportContext


def run_evidence_scan(
    report_context: ReportContext,
    *,
    progress_callback: Callable[
        [ScanProgress],
        None,
    ] | None = None,
) -> EvidenceScanResult:
    """Collect current-system evidence and retain report context."""

    if progress_callback is None:
        scan = run_scan()
    else:
        scan = run_scan(
            progress_callback=progress_callback,
        )

    return EvidenceScanResult(
        scan=scan,
        report_context=report_context,
    )
