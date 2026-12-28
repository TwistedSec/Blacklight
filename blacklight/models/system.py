from dataclasses import dataclass


@dataclass(frozen=True)
class SystemContextSnapshot:
    hostname: str
    user_account: str

    windows_name: str
    windows_product: str
    windows_edition: str
    windows_version: str
    windows_build: str

    architecture: str
    is_elevated: bool

    supported_os: bool
    support_status: str
