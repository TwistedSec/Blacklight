import json
import subprocess


class PackageInstallLocationCollectorError(RuntimeError):
    """Raised when AppX package location collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $records = @(
        Get-AppxPackage -ErrorAction Stop |
        Where-Object {
            -not [string]::IsNullOrWhiteSpace(
                [string]$_.PackageFamilyName
            ) -and
            -not [string]::IsNullOrWhiteSpace(
                [string]$_.InstallLocation
            )
        } |
        ForEach-Object {
            [PSCustomObject]@{
                PackageFamilyName = [string]$_.PackageFamilyName
                InstallLocation   = [string]$_.InstallLocation
            }
        } |
        Sort-Object PackageFamilyName, InstallLocation
    )

    ConvertTo-Json `
        -InputObject $records `
        -Depth 3 `
        -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def collect_package_install_locations(
    timeout_seconds: int = 60,
) -> dict[str, list[str]]:
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PackageInstallLocationCollectorError(
            "Unable to run the package location collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "Package location collection failed."

        raise PackageInstallLocationCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return {}

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise PackageInstallLocationCollectorError(
            "Package location collector returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise PackageInstallLocationCollectorError(
            "Package location collector returned malformed data."
        )

    locations: dict[str, list[str]] = {}

    for record in records:
        if not isinstance(record, dict):
            raise PackageInstallLocationCollectorError(
                "Package location record is malformed."
            )

        family_name = record.get("PackageFamilyName")
        install_location = record.get("InstallLocation")

        if (
            not isinstance(family_name, str)
            or not family_name.strip()
            or not isinstance(install_location, str)
            or not install_location.strip()
        ):
            raise PackageInstallLocationCollectorError(
                "Package location record is malformed."
            )

        family_name = family_name.strip()
        install_location = install_location.strip()

        family_locations = locations.setdefault(
            family_name,
            [],
        )

        if install_location not in family_locations:
            family_locations.append(install_location)

    return locations
