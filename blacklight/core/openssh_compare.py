from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationComparison,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilityComparison,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigComparison,
    OpenSshServerConfigSnapshot,
)


def _capability_identity(
    item: OpenSshCapabilitySnapshot,
) -> str:
    return item.capability_name.casefold()


def _authorized_key_location_identity(
    item: OpenSshAuthorizedKeyLocationSnapshot,
) -> tuple[str, str, str]:
    return (
        item.scope.casefold(),
        (
            item.user_sid.casefold()
            if item.user_sid
            else ""
        ),
        item.path.casefold(),
    )


def _canonical_fingerprints(
    fingerprints: tuple[
        OpenSshAuthorizedKeyFingerprintSnapshot,
        ...
    ],
) -> tuple[
    tuple[str, int, str],
    ...
]:
    return tuple(
        sorted(
            (
                (
                    item.algorithm.casefold(),
                    item.bits,
                    item.fingerprint,
                )
                for item in fingerprints
            ),
            key=lambda item: (
                item[0],
                item[1],
                item[2],
            ),
        )
    )


def _index_capabilities(
    items: tuple[
        OpenSshCapabilitySnapshot,
        ...
    ],
) -> dict[
    str,
    OpenSshCapabilitySnapshot,
]:
    indexed = {}

    for item in items:
        key = _capability_identity(item)

        if key in indexed:
            raise ValueError(
                "Duplicate OpenSSH capability identity: "
                f"{item.capability_name}."
            )

        indexed[key] = item

    return indexed


def _index_authorized_key_locations(
    items: tuple[
        OpenSshAuthorizedKeyLocationSnapshot,
        ...
    ],
) -> dict[
    tuple[str, str, str],
    OpenSshAuthorizedKeyLocationSnapshot,
]:
    indexed = {}

    for item in items:
        key = _authorized_key_location_identity(
            item
        )

        if key in indexed:
            raise ValueError(
                "Duplicate OpenSSH authorized-key "
                f"location identity: {item.path}."
            )

        indexed[key] = item

    return indexed


def compare_openssh_capability(
    baseline: OpenSshCapabilitySnapshot,
    current: OpenSshCapabilitySnapshot,
) -> OpenSshCapabilityComparison:
    if (
        _capability_identity(baseline)
        != _capability_identity(current)
    ):
        raise ValueError(
            "OpenSSH capability identities must "
            "match for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        OpenSshCapabilitySnapshot
    ):
        field_name = field_info.name

        if field_name == "capability_name":
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return OpenSshCapabilityComparison(
        status=status,
        capability_name=current.capability_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_openssh_server_config(
    baseline: OpenSshServerConfigSnapshot,
    current: OpenSshServerConfigSnapshot,
) -> OpenSshServerConfigComparison:
    changed_fields = []

    for field_info in fields(
        OpenSshServerConfigSnapshot
    ):
        field_name = field_info.name

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return OpenSshServerConfigComparison(
        status=status,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_openssh_authorized_key_location(
    baseline: OpenSshAuthorizedKeyLocationSnapshot,
    current: OpenSshAuthorizedKeyLocationSnapshot,
) -> OpenSshAuthorizedKeyLocationComparison:
    if (
        _authorized_key_location_identity(
            baseline
        )
        != _authorized_key_location_identity(
            current
        )
    ):
        raise ValueError(
            "OpenSSH authorized-key location "
            "identities must match for direct "
            "comparison."
        )

    changed_fields = []

    if baseline.present != current.present:
        changed_fields.append("present")

    if (
        _canonical_fingerprints(
            baseline.fingerprints
        )
        != _canonical_fingerprints(
            current.fingerprints
        )
    ):
        changed_fields.append("fingerprints")

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return OpenSshAuthorizedKeyLocationComparison(
        status=status,
        scope=current.scope,
        path=current.path,
        user_sid=current.user_sid,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_openssh_capability_sets(
    baseline_items: tuple[
        OpenSshCapabilitySnapshot,
        ...
    ],
    current_items: tuple[
        OpenSshCapabilitySnapshot,
        ...
    ],
) -> tuple[
    OpenSshCapabilityComparison,
    ...
]:
    baseline_by_key = _index_capabilities(
        baseline_items
    )
    current_by_key = _index_capabilities(
        current_items
    )

    results = []

    for key in sorted(
        set(baseline_by_key)
        | set(current_by_key)
    ):
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None:
            results.append(
                OpenSshCapabilityComparison(
                    status=ComparisonStatus.ADDED,
                    capability_name=(
                        current.capability_name
                    ),
                    current=current,
                )
            )

        elif current is None:
            results.append(
                OpenSshCapabilityComparison(
                    status=ComparisonStatus.REMOVED,
                    capability_name=(
                        baseline.capability_name
                    ),
                    baseline=baseline,
                )
            )

        else:
            results.append(
                compare_openssh_capability(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def compare_openssh_authorized_key_location_sets(
    baseline_items: tuple[
        OpenSshAuthorizedKeyLocationSnapshot,
        ...
    ],
    current_items: tuple[
        OpenSshAuthorizedKeyLocationSnapshot,
        ...
    ],
) -> tuple[
    OpenSshAuthorizedKeyLocationComparison,
    ...
]:
    baseline_by_key = (
        _index_authorized_key_locations(
            baseline_items
        )
    )
    current_by_key = (
        _index_authorized_key_locations(
            current_items
        )
    )

    results = []

    for key in sorted(
        set(baseline_by_key)
        | set(current_by_key)
    ):
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None:
            results.append(
                OpenSshAuthorizedKeyLocationComparison(
                    status=ComparisonStatus.ADDED,
                    scope=current.scope,
                    path=current.path,
                    user_sid=current.user_sid,
                    current=current,
                )
            )

        elif current is None:
            results.append(
                OpenSshAuthorizedKeyLocationComparison(
                    status=ComparisonStatus.REMOVED,
                    scope=baseline.scope,
                    path=baseline.path,
                    user_sid=baseline.user_sid,
                    baseline=baseline,
                )
            )

        else:
            results.append(
                compare_openssh_authorized_key_location(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def get_openssh_capability_changes(
    comparisons: tuple[
        OpenSshCapabilityComparison,
        ...
    ],
) -> tuple[
    OpenSshCapabilityComparison,
    ...
]:
    return tuple(
        item
        for item in comparisons
        if item.status
        != ComparisonStatus.UNCHANGED
    )


def get_openssh_authorized_key_location_changes(
    comparisons: tuple[
        OpenSshAuthorizedKeyLocationComparison,
        ...
    ],
) -> tuple[
    OpenSshAuthorizedKeyLocationComparison,
    ...
]:
    return tuple(
        item
        for item in comparisons
        if item.status
        != ComparisonStatus.UNCHANGED
    )


def get_openssh_server_config_change(
    comparison: OpenSshServerConfigComparison,
) -> OpenSshServerConfigComparison | None:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return None

    return comparison
