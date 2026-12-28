import json
import subprocess


class SystemAddressCollectorError(RuntimeError):
    """Raised when local IP address collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $addresses = @(
        Get-NetIPAddress -ErrorAction Stop |
        Where-Object {
            $_.AddressFamily -in @("IPv4", "IPv6") -and
            $_.AddressState -ne "Invalid"
        } |
        ForEach-Object {
            [string]$_.IPAddress
        } |
        Where-Object {
            -not [string]::IsNullOrWhiteSpace($_)
        } |
        Sort-Object -Unique
    )

    ConvertTo-Json `
        -InputObject $addresses `
        -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def collect_system_addresses(
    timeout_seconds: int = 30,
) -> tuple[str, ...]:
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
        raise SystemAddressCollectorError(
            "Unable to run the system address collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "System address collection failed."

        raise SystemAddressCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise SystemAddressCollectorError(
            "System address collector returned invalid JSON."
        ) from exc

    if isinstance(data, str):
        values = [data]
    elif isinstance(data, list):
        values = data
    else:
        raise SystemAddressCollectorError(
            "System address collector returned malformed data."
        )

    addresses = []

    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise SystemAddressCollectorError(
                "System address record is malformed."
            )

        addresses.append(value.strip())

    return tuple(dict.fromkeys(addresses))
