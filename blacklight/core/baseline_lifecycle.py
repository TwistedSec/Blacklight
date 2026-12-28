from blacklight.models.baseline import (
    BaselineRecord,
)
from blacklight.models.scan import ScanSnapshot


def create_baseline_record(
    scan: ScanSnapshot,
    *,
    baseline_id: str,
    designated_by: str,
    designated_at: str,
) -> BaselineRecord:
    return BaselineRecord(
        baseline_id=baseline_id,
        machine_id=scan.metadata.machine_id,
        baseline_scan_id=scan.metadata.scan_id,
        created_at=designated_at,
        created_by=designated_by,
        updated_at=designated_at,
        updated_by=designated_by,
        revision=1,
    )


def update_baseline_record(
    baseline: BaselineRecord,
    scan: ScanSnapshot,
    *,
    designated_by: str,
    designated_at: str,
) -> BaselineRecord:
    if (
        baseline.machine_id
        != scan.metadata.machine_id
    ):
        raise ValueError(
            "Baseline update requires a scan "
            "from the same machine."
        )

    if (
        baseline.baseline_scan_id
        == scan.metadata.scan_id
    ):
        return baseline

    return BaselineRecord(
        baseline_id=baseline.baseline_id,
        machine_id=baseline.machine_id,
        baseline_scan_id=scan.metadata.scan_id,
        created_at=baseline.created_at,
        created_by=baseline.created_by,
        updated_at=designated_at,
        updated_by=designated_by,
        revision=baseline.revision + 1,
    )


def validate_baseline_scan(
    baseline: BaselineRecord,
    scan: ScanSnapshot,
) -> None:
    if (
        baseline.machine_id
        != scan.metadata.machine_id
    ):
        raise ValueError(
            "Baseline machine ID does not "
            "match the scan."
        )

    if (
        baseline.baseline_scan_id
        != scan.metadata.scan_id
    ):
        raise ValueError(
            "Baseline scan ID does not "
            "match the designated scan."
        )
