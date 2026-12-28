from blacklight.core.baseline_scan_workflow import (
    BaselineScanResult,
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


def build_baseline_report(
    result: BaselineScanResult,
) -> ReportDocument:
    current_state = build_current_state_report(
        result.scan
    )
    baseline = result.baseline
    context = result.report_context

    baseline_section = ReportSection(
        title="Baseline Identification",
        fields=(
            ReportField(
                "Baseline ID",
                baseline.baseline_id,
            ),
            ReportField(
                "Machine ID",
                baseline.machine_id,
            ),
            ReportField(
                "Baseline Scan ID",
                baseline.baseline_scan_id,
            ),
            ReportField(
                "Created",
                baseline.created_at,
            ),
            ReportField(
                "Created by",
                baseline.created_by,
            ),
            ReportField(
                "Updated",
                baseline.updated_at,
            ),
            ReportField(
                "Updated by",
                baseline.updated_by,
            ),
            ReportField(
                "Revision",
                str(baseline.revision),
            ),
        ),
    )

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
            "Report context is supplied by the operator, "
            "not collected from the Windows system.",
        ),
    )

    return ReportDocument(
        title="Blacklight Full Baseline Report",
        sections=(
            baseline_section,
            context_section,
            *current_state.sections,
        ),
        groups=(
            ReportGroup(
                title="Baseline Details",
                section_titles=(
                    "Baseline Identification",
                    "Report Context",
                ),
            ),
            *current_state.groups,
        ),
    )
