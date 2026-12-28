import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    ScanIntegrityStatus,
    load_scan_artifact,
    save_scan,
    scan_to_dict,
)


def _scan():
    return ScanSnapshot(
        metadata=ScanMetadata(
            scan_id="scan-integrity-001",
            machine_id="machine-integrity-001",
            hostname="INTEGRITY-PC",
            started_at="2026-10-06T20:00:00-04:00",
            completed_at="2026-10-06T20:00:10-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0.26300",
            windows_build="26300",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"INTEGRITY-PC\Tech",
        )
    )


class ScanArtifactIntegrityTests(
    unittest.TestCase
):
    def test_saved_scan_loads_as_verified(
        self,
    ):
        snapshot = _scan()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "scan.json"
            )

            save_scan(snapshot, path)

            data = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            self.assertRegex(
                data["artifact_sha256"],
                r"^[0-9a-f]{64}$",
            )

            loaded = load_scan_artifact(
                path
            )

            self.assertEqual(
                loaded.scan,
                snapshot,
            )

            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )

            self.assertEqual(
                loaded.stored_sha256,
                data["artifact_sha256"],
            )

            self.assertEqual(
                loaded.computed_sha256,
                data["artifact_sha256"],
            )

    def test_modified_scan_loads_as_mismatch(
        self,
    ):
        snapshot = _scan()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "scan.json"
            )

            save_scan(snapshot, path)

            data = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            original_hash = (
                data["artifact_sha256"]
            )

            data["metadata"]["hostname"] = (
                "TAMPERED-PC"
            )

            path.write_text(
                json.dumps(
                    data,
                    indent=2,
                ),
                encoding="utf-8",
            )

            loaded = load_scan_artifact(
                path
            )

            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.MISMATCH,
            )

            self.assertEqual(
                loaded.stored_sha256,
                original_hash,
            )

            self.assertNotEqual(
                loaded.computed_sha256,
                original_hash,
            )

            self.assertEqual(
                loaded.scan.metadata.hostname,
                "TAMPERED-PC",
            )

    def test_json_reformatting_remains_verified(
        self,
    ):
        snapshot = _scan()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "scan.json"
            )

            save_scan(snapshot, path)

            data = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            path.write_text(
                json.dumps(
                    data,
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )

            loaded = load_scan_artifact(
                path
            )

            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )


    def test_legacy_scan_without_hash_is_unverified(
        self,
    ):
        snapshot = _scan()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "legacy-scan.json"
            )

            path.write_text(
                json.dumps(
                    scan_to_dict(snapshot),
                    indent=2,
                ),
                encoding="utf-8",
            )

            loaded = load_scan_artifact(
                path
            )

            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.UNVERIFIED,
            )

            self.assertIsNone(
                loaded.stored_sha256
            )

            self.assertRegex(
                loaded.computed_sha256,
                r"^[0-9a-f]{64}$",
            )

            self.assertEqual(
                loaded.scan,
                snapshot,
            )


if __name__ == "__main__":
    unittest.main()
