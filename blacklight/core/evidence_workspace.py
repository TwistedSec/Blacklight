import json
from datetime import datetime
from pathlib import Path
import tempfile


_INVALID_FOLDER_CHARACTERS = '<>:"/\\|?*'


def sanitize_folder_component(
    value: str,
) -> str:
    sanitized = "".join(
        "_"
        if character in _INVALID_FOLDER_CHARACTERS
        else character
        for character in value.strip()
    )

    sanitized = sanitized.rstrip(" .")

    return sanitized or "Unknown"


def build_machine_workspace(
    evidence_root: str | Path,
    owner_name: str,
    machine_id: str,
) -> Path:
    # Keep evidence ownership and machine identity in one shared path
    # rule so evidence workflows cannot organize scans
    # differently.
    return (
        Path(evidence_root)
        / sanitize_folder_component(owner_name)
        / sanitize_folder_component(machine_id)
    )

def build_baseline_destination(
    evidence_root: str | Path,
    owner_name: str,
    machine_id: str,
) -> Path:
    return (
        build_machine_workspace(
            evidence_root,
            owner_name,
            machine_id,
        )
        / "baseline"
    )


def build_comparison_destination(
    evidence_root: str | Path,
    owner_name: str,
    machine_id: str,
    completed_at: str,
) -> Path:
    completion_time = datetime.fromisoformat(
        completed_at
    )

    return (
        build_machine_workspace(
            evidence_root,
            owner_name,
            machine_id,
        )
        / (
            "comparison_"
            f"{completion_time:%Y-%m-%d_%H%M%S}"
        )
    )

def find_machine_workspace(
    evidence_root: str | Path,
    owner_name: str,
    machine_id: str,
) -> Path | None:
    owner_path = (
        Path(evidence_root)
        / sanitize_folder_component(owner_name)
    )

    if not owner_path.is_dir():
        return None

    found = None

    for directory in owner_path.iterdir():
        if not directory.is_dir():
            continue

        history_path = directory / "machine-history.json"

        if not history_path.is_file():
            continue

        history = json.loads(
            history_path.read_text(encoding="utf-8")
        )

        if not isinstance(history, dict):
            raise ValueError("Invalid machine history record.")

        if history.get("machine_id") != machine_id:
            continue

        from blacklight.storage.baseline_file import (
            load_baseline_record,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
        )

        scan_paths = []
        baseline_dir = directory / "baseline"
        baseline_scan = baseline_dir / "scan.json"
        baseline_record = baseline_dir / "baseline-record.json"

        if baseline_scan.is_file() != baseline_record.is_file():
            raise ValueError(
                "Incomplete baseline evidence for Machine ID."
            )

        if baseline_scan.is_file():
            record = load_baseline_record(baseline_record)

            if record.machine_id != machine_id:
                raise ValueError(
                    "Machine ID mismatch in baseline record."
                )

            scan_paths.append(baseline_scan)

        for entry in directory.iterdir():
            if not entry.is_dir():
                continue

            if not entry.name.startswith("comparison_"):
                continue

            comparison_scan = entry / "scan.json"
            comparison_review = entry / "review.json"

            if (
                comparison_scan.is_file()
                != comparison_review.is_file()
            ):
                raise ValueError(
                    "Incomplete comparison evidence for Machine ID."
                )

            if comparison_scan.is_file():
                scan_paths.append(comparison_scan)

        # A human-readable folder and its history record are
        # not sufficient proof of the underlying machine identity.
        # Include standalone evidence in integrity checks.
        for entry in directory.iterdir():
            if not entry.is_dir():
                continue
            if not entry.name.startswith('scan_'):
                continue
            scan_path = entry / 'scan.json'
            if scan_path.is_file():
                scan_paths.append(scan_path)

        for scan_path in scan_paths:
            artifact = load_scan_artifact(scan_path)

            if artifact.scan.metadata.machine_id != machine_id:
                raise ValueError(
                    "Machine ID mismatch in saved evidence."
                )

            if artifact.integrity_status != ScanIntegrityStatus.VERIFIED:
                raise ValueError(
                    "Saved scan integrity could not be verified."
                )

        if found is not None:
            raise ValueError(
                "Multiple workspaces match the same Machine ID."
            )

        found = directory

    legacy_path = (
        owner_path
        / sanitize_folder_component(machine_id)
    )
    legacy_baseline = legacy_path / "baseline"

    has_baseline = (
        (legacy_baseline / "scan.json").is_file()
        and (legacy_baseline / "baseline-record.json").is_file()
    )

    has_comparison = (
        legacy_path.is_dir()
        and any(
            entry.is_dir()
            and entry.name.startswith("comparison_")
            and (entry / "scan.json").is_file()
            and (entry / "review.json").is_file()
            for entry in legacy_path.iterdir()
        )
    )

    if (
        legacy_path.is_dir()
        and not (legacy_path / "machine-history.json").exists()
        and (has_baseline or has_comparison)
    ):
        from blacklight.storage.baseline_file import (
            load_baseline_record,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
        )

        scan_paths = []

        if has_baseline:
            record = load_baseline_record(
                legacy_baseline / "baseline-record.json"
            )

            if record.machine_id != machine_id:
                raise ValueError(
                    "Machine ID mismatch in baseline record."
                )

            scan_paths.append(
                legacy_baseline / "scan.json"
            )

        scan_paths.extend(
            entry / "scan.json"
            for entry in legacy_path.iterdir()
            if entry.is_dir()
            and entry.name.startswith("comparison_")
            and (entry / "scan.json").is_file()
            and (entry / "review.json").is_file()
        )

        # Folder names alone cannot establish machine identity.
        # Verify every recognized scan before trusting the workspace.
        for scan_path in scan_paths:
            artifact = load_scan_artifact(scan_path)

            if artifact.scan.metadata.machine_id != machine_id:
                raise ValueError(
                    "Machine ID mismatch in saved evidence."
                )

            if artifact.integrity_status != ScanIntegrityStatus.VERIFIED:
                raise ValueError(
                    "Saved scan integrity could not be verified."
                )

        if found is not None and found != legacy_path:
            raise ValueError(
                "Multiple workspaces match the same Machine ID."
            )

        return legacy_path

    return found


def resolve_machine_workspace(
    evidence_root: str | Path,
    owner_name: str,
    machine_id: str,
    *,
    device_label: str | None = None,
    hostname: str | None = None,
) -> Path:
    # Stable machine identity takes priority over folder labels.
    existing = find_machine_workspace(
        evidence_root,
        owner_name,
        machine_id,
    )

    if existing is not None:
        # Only an explicit technician label can request a role change.
        # Hostname fallback must not silently rename existing machines.
        manual_label = (
            device_label.strip()
            if isinstance(device_label, str)
            else ""
        )

        # RC1 folders are identified by their Machine ID rather
        # than an established human-readable workstation label.
        history_path = existing / "machine-history.json"

        if manual_label and history_path.is_file():
            requested_label = sanitize_folder_component(
                manual_label
            )

            if (
                existing.name.casefold()
                != requested_label.casefold()
            ):
                raise ValueError(
                    "Workstation label change requires "
                    "technician confirmation."
                )

        return existing

    # Technician labels take priority over Windows hostnames.
    label = (
        device_label.strip()
        if isinstance(device_label, str)
        else ""
    )

    if not label:
        label = (
            hostname.strip()
            if isinstance(hostname, str)
            else ""
        )

    if not label:
        label = machine_id

    workspace = (
        Path(evidence_root)
        / sanitize_folder_component(owner_name)
        / sanitize_folder_component(label)
    )

    # Never associate another machine's existing folder
    # based on its human-readable label alone.
    if workspace.exists():
        raise FileExistsError(
            "Workstation folder already exists; "
            "machine identity has not been established."
        )

    return workspace


def relabel_machine_workspace(
    workspace: str | Path,
    *,
    machine_id: str,
    new_label: str,
    observed_at: str,
    confirmed: bool = False,
) -> Path:
    if not confirmed:
        raise ValueError(
            "Workstation label change requires technician confirmation."
        )

    original = Path(workspace)

    if not original.is_dir():
        raise FileNotFoundError(
            "Existing machine workspace was not found."
        )

    if not isinstance(new_label, str) or not new_label.strip():
        raise ValueError("New workstation label cannot be blank.")

    target = original.with_name(
        sanitize_folder_component(new_label)
    )

    same_label = (
        target.name.casefold() == original.name.casefold()
    )

    if not same_label and target.exists():
        raise FileExistsError(
            "Requested workstation label already exists."
        )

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

    from blacklight.storage.baseline_file import (
        load_baseline_record,
    )
    from blacklight.storage.scan_file import (
        ScanIntegrityStatus,
        load_scan_artifact,
    )

    # Validate all recognized saved evidence before moving
    # the workspace. Directory names are not proof of identity.
    scan_paths = list(original.rglob("scan.json"))

    if not scan_paths:
        raise ValueError(
            "No saved scan evidence to establish Machine ID."
        )

    for scan_path in scan_paths:
        artifact = load_scan_artifact(scan_path)

        if artifact.scan.metadata.machine_id != machine_id:
            raise ValueError(
                "Machine ID mismatch in saved evidence."
            )

        if artifact.integrity_status != ScanIntegrityStatus.VERIFIED:
            raise ValueError(
                "Saved scan integrity could not be verified."
            )

    for record_path in original.rglob("baseline-record.json"):
        record = load_baseline_record(record_path)

        if record.machine_id != machine_id:
            raise ValueError(
                "Machine ID mismatch in baseline record."
            )

    # Even an unchanged label must pass identity and
    # saved-evidence verification before returning.
    if same_label:
        return original

    # The observation time documents when Blacklight
    # recorded the reassignment, not necessarily when
    # the physical machine was moved.
    history["label_changes"] = [
        *changes,
        {
            "previous_label": original.name,
            "new_label": target.name,
            "observed_at": observed_at,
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

        if target.exists():
            raise FileExistsError(
                "Requested workstation label already exists."
            )

        # Move the complete folder without modifying the
        # original scan artifacts or baseline archives.
        original.rename(target)
        renamed = True

        (target / staged_path.name).replace(
            target / "machine-history.json"
        )

    except Exception:
        if renamed:
            try:
                target.rename(original)
            except OSError as rollback_error:
                raise RuntimeError(
                    "Workstation rename rollback failed; "
                    f"evidence preserved at {target}"
                ) from rollback_error
        raise

    finally:
        if staged_path is not None:
            for directory in (original, target):
                (directory / staged_path.name).unlink(
                    missing_ok=True
                )

    return target


def record_machine_workspace_identity(
    workspace: str | Path,
    machine_id: str,
) -> Path:
    """Record machine identity after the first successful evidence save."""
    if not isinstance(machine_id, str) or not machine_id.strip():
        raise ValueError("Machine ID cannot be blank.")

    history_path = Path(workspace) / "machine-history.json"

    # Never overwrite an existing identity record.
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
        raise

    return history_path


def list_workspace_owners(
    evidence_root: str | Path,
) -> tuple[str, ...]:
    root = Path(evidence_root)

    if not root.exists():
        return ()

    # Only direct child directories represent reusable owner workspaces.
    # Files or deeper folders are not treated as owner selections.
    owners = sorted(
        (
            child.name
            for child in root.iterdir()
            if child.is_dir()
        ),
        key=str.casefold,
    )

    return tuple(owners)
