import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import shutil
import tempfile

from blacklight.core.evidence_workspace import (
    build_baseline_destination as build_workspace_baseline_destination,
    find_machine_workspace,
    sanitize_folder_component,
)
from blacklight.core.baseline_lifecycle import (
    validate_baseline_scan,
)
from blacklight.core.baseline_scan_workflow import (
    BaselineScanResult,
)
from blacklight.storage.baseline_file import (
    save_baseline_record,
)
from blacklight.storage.scan_file import (
    save_scan,
)


@dataclass(frozen=True)
class SavedBaseline:
    scan_path: Path
    baseline_record_path: Path


def build_baseline_destination(
    parent: str | Path,
    organization: str,
    machine_id: str,
) -> Path:
    return build_workspace_baseline_destination(
        parent,
        organization,
        machine_id,
    )

def save_baseline_under_parent(
    result: BaselineScanResult,
    parent: str | Path,
    owner_name: str,
    *,
    replace_existing: bool = False,
    confirm_label_change: bool = False,
) -> SavedBaseline:
    # Storage ownership is selected explicitly by the operator.
    # Machine identity remains anchored to Blacklight's stable ID.
    machine_id = result.baseline.machine_id
    destination = build_baseline_destination(
        parent,
        owner_name,
        machine_id,
    )

    device_label = getattr(
        result.report_context,
        "device_label",
        None,
    )

    # Only a technician-entered label can request a
    # workstation role change. Hostnames are fallback names.
    manual_label_supplied = (
        isinstance(device_label, str)
        and bool(device_label.strip())
    )

    # Use the Windows hostname when no technician label is supplied.
    # Machine ID remains the fallback when neither is available.
    if not isinstance(device_label, str) or not device_label.strip():
        device_label = getattr(
            getattr(result.scan, "metadata", None),
            "hostname",
            None,
        )

    new_workspace = None
    rename_to = None

    if isinstance(device_label, str) and device_label.strip():
        existing_workspace = find_machine_workspace(
            parent,
            owner_name,
            machine_id,
        )

        if existing_workspace is not None:
            # A different label may indicate a workstation role
            # change. Never silently reassign machine history.
            requested_label = sanitize_folder_component(device_label)

            if (
                manual_label_supplied
                and existing_workspace.name.casefold()
                != requested_label.casefold()
            ):
                if not confirm_label_change:
                    raise ValueError(
                        "Workstation label change requires "
                        "technician confirmation."
                    )

                rename_to = existing_workspace.with_name(
                    requested_label
                )

                if rename_to.exists():
                    raise FileExistsError(
                        "Requested workstation label already exists."
                    )

            destination = existing_workspace / "baseline"
        else:
            proposed_workspace = (
                Path(parent)
                / sanitize_folder_component(owner_name)
                / sanitize_folder_component(device_label)
            )

            # Never claim an existing folder based on its label alone.
            if proposed_workspace.exists():
                raise FileExistsError(
                    "Workstation label already exists; "
                    "machine identity has not been established."
                )

            destination = proposed_workspace / "baseline"
            new_workspace = proposed_workspace

    save_kwargs = {}
    if replace_existing:
        save_kwargs["replace_existing"] = True

    saved = save_baseline(
        result,
        destination,
        **save_kwargs,
    )

    if new_workspace is not None:
        new_workspace.mkdir(parents=True, exist_ok=True)
        history_path = new_workspace / "machine-history.json"

        # Record identity only after a successful baseline save.
        # Exclusive creation prevents overwriting an existing record.
        created = False
        try:
            with history_path.open("x", encoding="utf-8") as file:
                created = True
                json.dump(
                    {"machine_id": machine_id},
                    file,
                    indent=2,
                )
                file.write("\n")
        except Exception:
            if created:
                history_path.unlink(missing_ok=True)
            # Never delete saved evidence after a metadata failure.
            raise

    if rename_to is not None:
        original = destination.parent
        history_path = original / "machine-history.json"

        history = json.loads(
            history_path.read_text(encoding="utf-8")
        )

        if (
            not isinstance(history, dict)
            or history.get("machine_id") != machine_id
        ):
            raise ValueError(
                "Machine ID mismatch in workstation history."
            )

        changes = history.get("label_changes", [])
        if not isinstance(changes, list):
            raise ValueError("Invalid workstation label history.")

        # Preserve previous assignments rather than rewriting them.
        history["label_changes"] = [
            *changes,
            {
                "previous_label": original.name,
                "new_label": rename_to.name,
                "observed_at": result.scan.metadata.completed_at,
            },
        ]

        staged_path = None
        renamed = False

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=original,
                prefix=".blacklight-history-",
                suffix=".tmp",
                delete=False,
            ) as file:
                staged_path = Path(file.name)
                json.dump(history, file, indent=2)
                file.write("\n")

            if rename_to.exists():
                raise FileExistsError(
                    "Requested workstation label already exists."
                )

            # The baseline has already been saved successfully.
            # Renaming retains the existing evidence and archives.
            original.rename(rename_to)
            renamed = True

            (rename_to / staged_path.name).replace(
                rename_to / "machine-history.json"
            )

        except Exception:
            if renamed:
                try:
                    rename_to.rename(original)
                except OSError as rollback_error:
                    raise RuntimeError(
                        "Workstation rename could not be rolled back; "
                        f"evidence preserved at {rename_to}"
                    ) from rollback_error
            raise
        finally:
            if staged_path is not None:
                (original / staged_path.name).unlink(
                    missing_ok=True
                )

        return SavedBaseline(
            scan_path=(
                rename_to / saved.scan_path.relative_to(original)
            ),
            baseline_record_path=(
                rename_to
                / saved.baseline_record_path.relative_to(original)
            ),
        )

    return saved


def _replace_existing_baseline(
    result: BaselineScanResult,
    destination: Path,
) -> SavedBaseline:
    # Refuse to discard unexpected evidence during replacement.
    expected = {
        "scan.json",
        "baseline-record.json",
    }
    if any(
        item.name not in expected
        for item in destination.iterdir()
    ):
        raise FileExistsError(
            "Baseline contains unexpected entries; "
            "replacement refused."
        )

    archive_path = destination.parent / (
        "archived_baseline_"
        f"{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S_%fZ}"
    )

    if archive_path.exists():
        raise FileExistsError(
            "Baseline archive destination already exists."
        )

    workspace = Path(
        tempfile.mkdtemp(
            prefix=".blacklight-replacement-",
            dir=destination.parent,
        )
    )
    staged = workspace / "new"
    original = workspace / "original"
    try:
        staged.mkdir()

        save_scan(
            result.scan,
            staged / "scan.json",
        )
        save_baseline_record(
            result.baseline,
            staged / "baseline-record.json",
        )

        # Both artifacts are ready before moving the original.
        destination.rename(original)

        try:
            staged.rename(destination)
        except Exception:
            try:
                original.rename(destination)
            except OSError as rollback_error:
                # Never delete the surviving original evidence.
                raise RuntimeError(
                    "Baseline replacement failed; "
                    f"original preserved at {original}"
                ) from rollback_error
            raise

        # Preserve history, and restore the active baseline
        # if permanent archival cannot be completed.
        try:
            original.rename(archive_path)
        except OSError as archive_error:
            try:
                destination.rename(staged)
                original.rename(destination)
            except OSError as rollback_error:
                # Both versions remain available for recovery.
                raise RuntimeError(
                    "Baseline archival failed and rollback failed; "
                    f"original evidence at {original}, "
                    f"replacement at {staged} or {destination}."
                ) from rollback_error

            raise RuntimeError(
                "Baseline archival failed; "
                "original baseline restored."
            ) from archive_error

        return SavedBaseline(
            scan_path=destination / "scan.json",
            baseline_record_path=(
                destination / "baseline-record.json"
            ),
        )
    finally:
        # Never remove an original awaiting recovery.
        if not original.exists():
            shutil.rmtree(
                workspace,
                ignore_errors=True,
            )


def save_baseline(
    result: BaselineScanResult,
    destination: str | Path,
    *,
    replace_existing: bool = False,
) -> SavedBaseline:
    destination_path = Path(
        destination
    )

    scan_path = (
        destination_path / "scan.json"
    )
    baseline_record_path = (
        destination_path / "baseline-record.json"
    )

    validate_baseline_scan(
        result.baseline,
        result.scan,
    )

    existing_scan = scan_path.exists()
    existing_record = baseline_record_path.exists()

    if (
        replace_existing
        and existing_scan
        and existing_record
    ):
        return _replace_existing_baseline(
            result,
            destination_path,
        )

    if existing_scan or existing_record:
        raise FileExistsError(
            "Baseline destination already contains "
            "Blacklight artifacts."
        )

    destination_path.mkdir(
        parents=True,
        exist_ok=True,
    )

    staging_path = Path(
        tempfile.mkdtemp(
            prefix=".blacklight-staging-",
            dir=destination_path,
        )
    )

    staged_scan_path = (
        staging_path / "scan.json"
    )
    staged_baseline_record_path = (
        staging_path / "baseline-record.json"
    )

    scan_published = False
    record_published = False

    try:
        save_scan(
            result.scan,
            staged_scan_path,
        )
        save_baseline_record(
            result.baseline,
            staged_baseline_record_path,
        )

        staged_scan_path.replace(
            scan_path
        )
        scan_published = True

        staged_baseline_record_path.replace(
            baseline_record_path
        )
        record_published = True
    except Exception:
        if (
            scan_published
            and not record_published
        ):
            scan_path.unlink(
                missing_ok=True
            )

        if (
            record_published
            and not scan_published
        ):
            baseline_record_path.unlink(
                missing_ok=True
            )

        raise
    finally:
        shutil.rmtree(
            staging_path,
            ignore_errors=True,
        )

    return SavedBaseline(
        scan_path=scan_path,
        baseline_record_path=baseline_record_path,
    )
