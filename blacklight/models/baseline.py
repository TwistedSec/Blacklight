from dataclasses import dataclass, field

from blacklight.models.firewall import FirewallRuleSnapshot


BASELINE_FORMAT_VERSION = 1


@dataclass(frozen=True)
class BaselineMetadata:
    baseline_id: str
    machine_id: str
    hostname: str
    captured_at: str
    user_account: str

    blacklight_version: str

    windows_name: str
    windows_version: str
    windows_build: str
    architecture: str

    baseline_format_version: int = BASELINE_FORMAT_VERSION


@dataclass(frozen=True)
class BaselineSnapshot:
    metadata: BaselineMetadata
    firewall_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )



BASELINE_RECORD_FORMAT_VERSION = 1


@dataclass(frozen=True)
class BaselineRecord:
    baseline_id: str
    machine_id: str
    baseline_scan_id: str

    created_at: str
    created_by: str

    updated_at: str
    updated_by: str

    revision: int = 1

    def __post_init__(self):
        text_fields = (
            ("baseline_id", self.baseline_id),
            ("machine_id", self.machine_id),
            (
                "baseline_scan_id",
                self.baseline_scan_id,
            ),
            ("created_at", self.created_at),
            ("created_by", self.created_by),
            ("updated_at", self.updated_at),
            ("updated_by", self.updated_by),
        )

        for field_name, value in text_fields:
            if (
                not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    f"{field_name} must be "
                    "a non-empty string."
                )

        if (
            isinstance(self.revision, bool)
            or not isinstance(
                self.revision,
                int,
            )
            or self.revision < 1
        ):
            raise ValueError(
                "revision must be a positive integer."
            )
