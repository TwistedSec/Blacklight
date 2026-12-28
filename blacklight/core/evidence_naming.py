"""Shared evidence directory naming."""

from datetime import datetime, timezone


def scan_run_folder_name() -> str:
    """Generate a UTC timestamped evidence directory name."""
    timestamp = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d_%H%M%S_%fZ"
    )
    return f"scan_{timestamp}"
