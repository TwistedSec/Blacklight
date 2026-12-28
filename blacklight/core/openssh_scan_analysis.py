from dataclasses import dataclass

from blacklight.core.openssh_compare import (
    compare_openssh_authorized_key_location_sets,
    compare_openssh_capability_sets,
    compare_openssh_server_config,
    get_openssh_authorized_key_location_changes,
    get_openssh_capability_changes,
    get_openssh_server_config_change,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyLocationComparison,
    OpenSshCapabilityComparison,
    OpenSshServerConfigComparison,
)
from blacklight.models.scan import ScanSnapshot


_OPENSSH_CAPABILITY_COLLECTOR = (
    "openssh_capabilities"
)

_OPENSSH_CONFIG_COLLECTOR = (
    "openssh_server_config"
)

_OPENSSH_AUTHORIZED_KEYS_COLLECTOR = (
    "openssh_authorized_keys"
)


@dataclass(frozen=True)
class OpenSshScanAnalysis:
    capabilities: (
        tuple[
            OpenSshCapabilityComparison,
            ...,
        ]
        | None
    )

    server_config: (
        OpenSshServerConfigComparison | None
    )

    authorized_key_locations: (
        tuple[
            OpenSshAuthorizedKeyLocationComparison,
            ...,
        ]
        | None
    )


def _collector_unavailable(
    scan: ScanSnapshot,
    collector_name: str,
) -> bool:
    return any(
        error.collector == collector_name
        for error in scan.collection_errors
    )


def analyze_openssh_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> OpenSshScanAnalysis:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "OpenSSH scan comparison requires "
            "scans from the same machine."
        )

    capabilities = None
    server_config = None
    authorized_key_locations = None

    capability_evidence_available = (
        not _collector_unavailable(
            baseline,
            _OPENSSH_CAPABILITY_COLLECTOR,
        )
        and not _collector_unavailable(
            current,
            _OPENSSH_CAPABILITY_COLLECTOR,
        )
    )

    if capability_evidence_available:
        capabilities = (
            compare_openssh_capability_sets(
                baseline.openssh_capabilities,
                current.openssh_capabilities,
            )
        )

    config_evidence_available = (
        not _collector_unavailable(
            baseline,
            _OPENSSH_CONFIG_COLLECTOR,
        )
        and not _collector_unavailable(
            current,
            _OPENSSH_CONFIG_COLLECTOR,
        )
    )

    if (
        config_evidence_available
        and baseline.openssh_server_config
        is not None
        and current.openssh_server_config
        is not None
    ):
        server_config = (
            compare_openssh_server_config(
                baseline.openssh_server_config,
                current.openssh_server_config,
            )
        )

    authorized_key_evidence_available = (
        not _collector_unavailable(
            baseline,
            _OPENSSH_AUTHORIZED_KEYS_COLLECTOR,
        )
        and not _collector_unavailable(
            current,
            _OPENSSH_AUTHORIZED_KEYS_COLLECTOR,
        )
    )

    if authorized_key_evidence_available:
        authorized_key_locations = (
            compare_openssh_authorized_key_location_sets(
                baseline
                .openssh_authorized_key_locations,
                current
                .openssh_authorized_key_locations,
            )
        )

    return OpenSshScanAnalysis(
        capabilities=capabilities,
        server_config=server_config,
        authorized_key_locations=(
            authorized_key_locations
        ),
    )


def get_openssh_scan_changes(
    analysis: OpenSshScanAnalysis,
) -> OpenSshScanAnalysis:
    capabilities = None

    if analysis.capabilities is not None:
        capabilities = (
            get_openssh_capability_changes(
                analysis.capabilities
            )
        )

    server_config = None

    if analysis.server_config is not None:
        server_config = (
            get_openssh_server_config_change(
                analysis.server_config
            )
        )

    authorized_key_locations = None

    if (
        analysis.authorized_key_locations
        is not None
    ):
        authorized_key_locations = (
            get_openssh_authorized_key_location_changes(
                analysis.authorized_key_locations
            )
        )

    return OpenSshScanAnalysis(
        capabilities=capabilities,
        server_config=server_config,
        authorized_key_locations=(
            authorized_key_locations
        ),
    )
