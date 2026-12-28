import json
from pathlib import Path

from blacklight.models.expected_change import (
    EXPECTED_CHANGE_FORMAT_VERSION,
    ExpectedChange,
    ExpectedChangeSet,
)
from blacklight.models.review import (
    ChangeReference,
)


class ExpectedChangeFileError(Exception):
    """Raised when an expected-change file is invalid or unsupported."""


def expected_change_set_to_dict(
    expected: ExpectedChangeSet,
) -> dict:
    return {
        "expected_change_format_version": (
            EXPECTED_CHANGE_FORMAT_VERSION
        ),
        "machine_id": expected.machine_id,
        "baseline_scan_id": (
            expected.baseline_scan_id
        ),
        "changes": [
            {
                "change_reference": {
                    "category": (
                        change
                        .change_reference
                        .category
                    ),
                    "identity": list(
                        change
                        .change_reference
                        .identity
                    ),
                },
                "reason": change.reason,
                "recorded_by": (
                    change.recorded_by
                ),
                "recorded_at": (
                    change.recorded_at
                ),
            }
            for change in expected.changes
        ],
    }


def _parse_reference(
    data,
) -> ChangeReference:
    if not isinstance(data, dict):
        raise ExpectedChangeFileError(
            "Expected-change reference must "
            "be a JSON object."
        )

    identity = data.get("identity")

    if not isinstance(identity, list):
        raise ExpectedChangeFileError(
            "Expected-change reference identity "
            "must be a JSON array."
        )

    try:
        return ChangeReference(
            category=data["category"],
            identity=tuple(identity),
        )
    except KeyError as exc:
        raise ExpectedChangeFileError(
            "Expected-change reference is "
            "missing a required field."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise ExpectedChangeFileError(
            "Expected-change reference is "
            "malformed."
        ) from exc


def _parse_change(
    data,
) -> ExpectedChange:
    if not isinstance(data, dict):
        raise ExpectedChangeFileError(
            "Expected-change entry must be "
            "a JSON object."
        )

    if "change_reference" not in data:
        raise ExpectedChangeFileError(
            "Expected-change entry is missing "
            "its change reference."
        )

    reference = _parse_reference(
        data["change_reference"]
    )

    try:
        return ExpectedChange(
            change_reference=reference,
            reason=data["reason"],
            recorded_by=data["recorded_by"],
            recorded_at=data["recorded_at"],
        )
    except KeyError as exc:
        raise ExpectedChangeFileError(
            "Expected-change entry is missing "
            "a required field."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise ExpectedChangeFileError(
            "Expected-change entry is malformed."
        ) from exc


def expected_change_set_from_dict(
    data,
) -> ExpectedChangeSet:
    if not isinstance(data, dict):
        raise ExpectedChangeFileError(
            "Expected-change file root must be "
            "a JSON object."
        )

    if (
        "expected_change_format_version"
        not in data
    ):
        raise ExpectedChangeFileError(
            "Expected-change file is missing "
            "its format version."
        )

    version = data[
        "expected_change_format_version"
    ]

    if (
        isinstance(version, bool)
        or not isinstance(version, int)
    ):
        raise ExpectedChangeFileError(
            "Expected-change format version "
            "must be an integer."
        )

    if (
        version
        != EXPECTED_CHANGE_FORMAT_VERSION
    ):
        raise ExpectedChangeFileError(
            "Unsupported expected-change "
            f"format version: {version}. "
            "Supported version: "
            f"{EXPECTED_CHANGE_FORMAT_VERSION}."
        )

    changes_data = data.get("changes")

    if not isinstance(changes_data, list):
        raise ExpectedChangeFileError(
            "Expected-change entries must be "
            "a JSON array."
        )

    changes = tuple(
        _parse_change(item)
        for item in changes_data
    )

    try:
        return ExpectedChangeSet(
            machine_id=data["machine_id"],
            baseline_scan_id=(
                data["baseline_scan_id"]
            ),
            changes=changes,
        )
    except KeyError as exc:
        raise ExpectedChangeFileError(
            "Expected-change file is missing "
            "a required field."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise ExpectedChangeFileError(
            "Expected-change file is malformed."
        ) from exc


def save_expected_change_set(
    expected: ExpectedChangeSet,
    path: str | Path,
) -> None:
    file_path = Path(path)

    with file_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            expected_change_set_to_dict(
                expected
            ),
            file,
            indent=2,
        )


def load_expected_change_set(
    path: str | Path,
) -> ExpectedChangeSet:
    file_path = Path(path)

    try:
        with file_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ExpectedChangeFileError(
            "Expected-change file contains "
            "invalid JSON."
        ) from exc

    return expected_change_set_from_dict(
        data
    )
