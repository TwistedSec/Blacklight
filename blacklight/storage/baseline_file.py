import json
from dataclasses import asdict
from pathlib import Path

from blacklight.models.baseline import (
    BASELINE_FORMAT_VERSION,
    BASELINE_RECORD_FORMAT_VERSION,
    BaselineMetadata,
    BaselineRecord,
    BaselineSnapshot,
)
from blacklight.storage.firewall_data import (
    FirewallDataError,
    parse_firewall_rules,
)


class BaselineFileError(Exception):
    """Raised when a Blacklight baseline file is invalid or unsupported."""


def legacy_baseline_to_dict(snapshot: BaselineSnapshot) -> dict:
    return asdict(snapshot)


def _validate_legacy_baseline_format_version(data: dict) -> None:
    if not isinstance(data, dict):
        raise BaselineFileError(
            "Baseline file root must be a JSON object."
        )

    metadata = data.get("metadata")

    if not isinstance(metadata, dict):
        raise BaselineFileError(
            "Baseline file is missing valid metadata."
        )

    if "baseline_format_version" not in metadata:
        raise BaselineFileError(
            "Baseline file is missing its format version."
        )

    version = metadata["baseline_format_version"]

    if version != BASELINE_FORMAT_VERSION:
        raise BaselineFileError(
            f"Unsupported baseline format version: {version}. "
            f"Supported version: {BASELINE_FORMAT_VERSION}."
        )


def _parse_legacy_metadata(data: dict) -> BaselineMetadata:
    try:
        return BaselineMetadata(**data["metadata"])
    except (KeyError, TypeError) as exc:
        raise BaselineFileError(
            "Baseline metadata is malformed."
        ) from exc


def _parse_legacy_firewall_rules(data: dict):
    try:
        return parse_firewall_rules(
            data.get("firewall_rules", [])
        )
    except FirewallDataError as exc:
        raise BaselineFileError(
            "Baseline firewall data is malformed."
        ) from exc


def legacy_baseline_from_dict(data: dict) -> BaselineSnapshot:
    _validate_legacy_baseline_format_version(data)
    metadata = _parse_legacy_metadata(data)
    firewall_rules = _parse_legacy_firewall_rules(data)

    return BaselineSnapshot(
        metadata=metadata,
        firewall_rules=firewall_rules,
    )


def save_legacy_baseline(
    snapshot: BaselineSnapshot,
    path: str | Path,
) -> None:
    file_path = Path(path)

    with file_path.open("w", encoding="utf-8") as file:
        json.dump(
            legacy_baseline_to_dict(snapshot),
            file,
            indent=2,
        )


def load_legacy_baseline(
    path: str | Path,
) -> BaselineSnapshot:
    file_path = Path(path)

    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise BaselineFileError(
            "Baseline file contains invalid JSON."
        ) from exc

    return legacy_baseline_from_dict(data)



def baseline_record_to_dict(
    record: BaselineRecord,
) -> dict:
    return {
        "baseline_record_format_version": (
            BASELINE_RECORD_FORMAT_VERSION
        ),
        "baseline_id": record.baseline_id,
        "machine_id": record.machine_id,
        "baseline_scan_id": (
            record.baseline_scan_id
        ),
        "created_at": record.created_at,
        "created_by": record.created_by,
        "updated_at": record.updated_at,
        "updated_by": record.updated_by,
        "revision": record.revision,
    }


def baseline_record_from_dict(
    data: dict,
) -> BaselineRecord:
    if not isinstance(data, dict):
        raise BaselineFileError(
            "Baseline record root must be "
            "a JSON object."
        )

    if (
        "baseline_record_format_version"
        not in data
    ):
        raise BaselineFileError(
            "Baseline record is missing its "
            "format version."
        )

    version = data[
        "baseline_record_format_version"
    ]

    if (
        isinstance(version, bool)
        or not isinstance(version, int)
    ):
        raise BaselineFileError(
            "Baseline record format version "
            "must be an integer."
        )

    if version != BASELINE_RECORD_FORMAT_VERSION:
        raise BaselineFileError(
            "Unsupported baseline record "
            f"format version: {version}. "
            "Supported version: "
            f"{BASELINE_RECORD_FORMAT_VERSION}."
        )

    try:
        return BaselineRecord(
            baseline_id=data["baseline_id"],
            machine_id=data["machine_id"],
            baseline_scan_id=(
                data["baseline_scan_id"]
            ),
            created_at=data["created_at"],
            created_by=data["created_by"],
            updated_at=data["updated_at"],
            updated_by=data["updated_by"],
            revision=data["revision"],
        )
    except KeyError as exc:
        raise BaselineFileError(
            "Baseline record is missing a "
            "required field."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise BaselineFileError(
            "Baseline record is malformed."
        ) from exc


def save_baseline_record(
    record: BaselineRecord,
    path: str | Path,
) -> None:
    file_path = Path(path)

    with file_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            baseline_record_to_dict(record),
            file,
            indent=2,
        )


def load_baseline_record(
    path: str | Path,
) -> BaselineRecord:
    file_path = Path(path)

    try:
        with file_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise BaselineFileError(
            "Baseline record file contains "
            "invalid JSON."
        ) from exc

    return baseline_record_from_dict(data)
