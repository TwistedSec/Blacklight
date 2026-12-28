from dataclasses import dataclass
from pathlib import Path
import shutil
import tempfile

from blacklight.core.evidence_workspace import (
    build_comparison_destination as build_workspace_comparison_destination,
    record_machine_workspace_identity,
    resolve_machine_workspace,
)
from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.review_context import (
    validate_comparison_review,
)
from blacklight.models.review import (
    ComparisonReview,
)
from blacklight.storage.review_file import (
    load_review,
    save_review,
)
from blacklight.storage.scan_file import (
    save_scan,
)


@dataclass(frozen=True)
class SavedComparison:
    scan_path: Path
    review_path: Path



def build_comparison_destination(
    parent: str | Path,
    owner_name: str,
    machine_id: str,
    completed_at: str,
) -> Path:
    return build_workspace_comparison_destination(
        parent,
        owner_name,
        machine_id,
        completed_at,
    )

def load_saved_comparison_review(
    result: ComparisonResult,
    review_path: str | Path,
) -> ComparisonReview:
    review = load_review(
        review_path
    )

    validate_comparison_review(
        review,
        result.baseline,
        result.current,
    )

    return review




def save_comparison_under_parent(
    result: ComparisonResult,
    review: ComparisonReview,
    parent: str | Path,
    owner_name: str,
) -> SavedComparison:
    # Find the physical machine's established workspace.
    # A hostname change must not rename it.
    machine_id = result.baseline_record.machine_id

    workspace = resolve_machine_workspace(
        parent,
        owner_name,
        machine_id,
        hostname=result.current.metadata.hostname,
    )

    # Preserve the existing comparison timestamp format.
    comparison_name = build_comparison_destination(
        parent,
        owner_name,
        machine_id,
        result.current.metadata.completed_at,
    ).name

    destination = workspace / comparison_name

    # Only a new machine workspace needs its first identity record.
    new_workspace = not workspace.exists()

    saved = save_comparison(
        result,
        review,
        destination,
    )

    # Do not publish identity metadata if evidence saving failed.
    if new_workspace:
        try:
            record_machine_workspace_identity(
                workspace,
                machine_id,
            )
        except Exception as exc:
            # The comparison was already saved successfully.
            # Report its location rather than removing evidence.
            raise RuntimeError(
                "Machine identity recording failed; "
                f"comparison evidence preserved at {destination}"
            ) from exc

    return saved



def save_comparison(
    result: ComparisonResult,
    review: ComparisonReview,
    destination: str | Path,
) -> SavedComparison:
    destination_path = Path(
        destination
    )

    scan_path = (
        destination_path / "scan.json"
    )
    review_path = (
        destination_path / "review.json"
    )

    validate_comparison_review(
        review,
        result.baseline,
        result.current,
    )

    if (
        scan_path.exists()
        or review_path.exists()
    ):
        raise FileExistsError(
            "Comparison destination already contains "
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
    staged_review_path = (
        staging_path / "review.json"
    )

    scan_published = False
    review_published = False

    try:
        save_scan(
            result.current,
            staged_scan_path,
        )
        save_review(
            review,
            staged_review_path,
        )

        staged_scan_path.replace(
            scan_path
        )
        scan_published = True

        staged_review_path.replace(
            review_path
        )
        review_published = True
    except Exception:
        if (
            scan_published
            and not review_published
        ):
            scan_path.unlink(
                missing_ok=True
            )

        if (
            review_published
            and not scan_published
        ):
            review_path.unlink(
                missing_ok=True
            )

        raise
    finally:
        shutil.rmtree(
            staging_path,
            ignore_errors=True,
        )

    return SavedComparison(
        scan_path=scan_path,
        review_path=review_path,
    )
