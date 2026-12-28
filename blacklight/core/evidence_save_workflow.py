"""Persist collected evidence without starting another scan."""

from pathlib import Path

from blacklight.core.evidence_workspace import (
    record_machine_workspace_identity,
    resolve_machine_workspace,
)
from blacklight.core.evidence_naming import scan_run_folder_name as _run_folder_name
from blacklight.models.scan import ScanSnapshot
from blacklight.storage.scan_file import save_scan


def save_evidence_under_parent(
    snapshot: ScanSnapshot,
    parent_directory: str | Path,
    owner_name: str,
    *,
    device_label: str | None = None,
) -> Path:
    """Save an existing scan in its machine-specific evidence workspace."""
    machine_id = snapshot.metadata.machine_id

    workspace = resolve_machine_workspace(
        parent_directory,
        owner_name,
        machine_id,
        device_label=device_label,
        hostname=snapshot.metadata.hostname,
    )

    new_workspace = not workspace.exists()

    # A unique directory prevents accidental evidence replacement.
    scan_directory = workspace / _run_folder_name()
    scan_directory.mkdir(parents=True, exist_ok=False)

    partial_path = scan_directory / "scan.json.partial"
    scan_path = scan_directory / "scan.json"

    # Publish only after serialization completes.
    save_scan(snapshot, partial_path)
    partial_path.rename(scan_path)

    if new_workspace:
        try:
            record_machine_workspace_identity(
                workspace,
                machine_id,
            )
        except Exception as exc:
            # Keep successfully saved evidence available for recovery.
            raise OSError(
                "Machine identity recording failed; "
                f"scan evidence preserved at {scan_path}"
            ) from exc

    return scan_path
