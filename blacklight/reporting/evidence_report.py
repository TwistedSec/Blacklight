"""Build standalone evidence reports from collected scan results."""

from blacklight.core.evidence_scan_workflow import (
    EvidenceScanResult,
)
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)
from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
)


def build_evidence_report(
    result: EvidenceScanResult,
) -> ReportDocument:
    """Separate operator-supplied context from observed evidence."""
    current_state = build_current_state_report(
        result.scan
    )
    context = result.report_context

    context_section = ReportSection(
        title="Report Context",
        fields=(
            ReportField(
                "Organization",
                context.organization,
            ),
            ReportField(
                "Device Label / Location",
                context.device_label,
            ),
            ReportField(
                "Technician Name",
                context.technician_name,
            ),
            ReportField(
                "Badge / Employee Number",
                (
                    "N/A"
                    if context.technician_badge_not_applicable
                    else context.technician_badge
                ),
            ),
        ),
        notes=(
            (
                "Report context is supplied by the operator, "
                "not collected from the Windows system."
            ),
        ),
    )

    return ReportDocument(
        title="Blacklight Full Evidence Report",
        sections=(
            context_section,
            *current_state.sections,
        ),
        groups=(
            ReportGroup(
                title="Evidence Report Context",
                section_titles=(
                    "Report Context",
                ),
            ),
            *current_state.groups,
        ),
    )
