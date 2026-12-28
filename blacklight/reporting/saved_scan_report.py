from blacklight.reporting.current_state_report import (
    build_current_state_report,
)
from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
)
from blacklight.storage.scan_file import (
    LoadedScanArtifact,
)


def build_saved_scan_report(
    artifact: LoadedScanArtifact,
) -> ReportDocument:
    current_state = build_current_state_report(
        artifact.scan
    )

    provenance = ReportSection(
        title="Saved Artifact",
        fields=(
            ReportField(
                "Source file",
                str(artifact.path),
            ),
            ReportField(
                "Integrity status",
                artifact.integrity_status.value,
            ),
            ReportField(
                "Stored SHA-256",
                (
                    artifact.stored_sha256
                    if artifact.stored_sha256 is not None
                    else "Not present"
                ),
            ),
            ReportField(
                "Computed SHA-256",
                artifact.computed_sha256,
            ),
        ),
        notes=(
            "This section describes the saved artifact. "
            "An unverified integrity status does not "
            "establish authenticity.",
        ),
    )

    return ReportDocument(
        title="Blacklight Full Saved Scan Report",
        sections=(
            provenance,
            *current_state.sections,
        ),
        groups=(
            ReportGroup(
                title="Saved Artifact",
                section_titles=(
                    "Saved Artifact",
                ),
            ),
            *current_state.groups,
        ),
    )
