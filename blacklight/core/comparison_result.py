from dataclasses import dataclass

from blacklight.core.comparison_workflow import (
    ComparisonWorkflowState,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.report_context import ReportContext
from blacklight.models.review import ComparisonReview
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class ComparisonResult:
    baseline_record: BaselineRecord
    baseline: ScanSnapshot
    current: ScanSnapshot
    comparison: ComparisonWorkflowState
    report_context: ReportContext | None = None
    review: ComparisonReview | None = None
