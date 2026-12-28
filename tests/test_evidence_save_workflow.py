import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class EvidenceSaveWorkflowTests(unittest.TestCase):
    def test_saves_existing_evidence_without_rescanning(self):
        from blacklight.core.evidence_save_workflow import (
            save_evidence_under_parent,
        )

        # Synthetic evidence: never scan the real machine.
        snapshot = SimpleNamespace(
            metadata=SimpleNamespace(
                machine_id="bl-synthetic-machine-001",
                hostname="TEST-PC",
            ),
        )

        def write_synthetic_scan(saved_snapshot, destination):
            self.assertIs(saved_snapshot, snapshot)
            Path(destination).write_text(
                '{"synthetic": true}',
                encoding="utf-8",
            )

        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "blacklight.core.evidence_save_workflow.save_scan",
                side_effect=write_synthetic_scan,
            ) as save_mock, patch(
                "blacklight.core.scan_runner.run_scan",
                side_effect=AssertionError(
                    "Saving must not rescan the machine."
                ),
            ):
                saved_path = save_evidence_under_parent(
                    snapshot,
                    temporary,
                    "Test Organization",
                    device_label="Lab Workstation",
                )

            saved_path = Path(saved_path)

            self.assertTrue(saved_path.is_file())
            self.assertEqual(saved_path.name, "scan.json")
            self.assertTrue(
                saved_path.parent.name.startswith("scan_")
            )
            self.assertEqual(
                saved_path.parent.parent.name,
                "Lab Workstation",
            )
            self.assertEqual(
                saved_path.parent.parent.parent.name,
                "Test Organization",
            )
            self.assertFalse(
                saved_path.with_name("scan.json.partial").exists()
            )

            history = json.loads(
                (
                    saved_path.parent.parent
                    / "machine-history.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(
                history["machine_id"],
                "bl-synthetic-machine-001",
            )
            save_mock.assert_called_once()


    def test_existing_scan_directory_is_never_overwritten(self):
        from blacklight.core.evidence_save_workflow import (
            save_evidence_under_parent,
        )
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
        )

        # Real serialization of entirely synthetic evidence.
        snapshot = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="synthetic-collision-scan-001",
                machine_id="bl-synthetic-machine-002",
                hostname="TEST-PC",
                started_at="2026-10-02T21:00:00-04:00",
                completed_at="2026-10-02T21:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"TEST-PC\\Tech",
            ),
        )

        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "blacklight.core.evidence_save_workflow."
                "_run_folder_name",
                return_value="scan_fixed",
            ), patch(
                "blacklight.core.scan_runner.run_scan",
                side_effect=AssertionError(
                    "Saving must not rescan the machine."
                ),
            ):
                original = save_evidence_under_parent(
                    snapshot,
                    temporary,
                    "Test Organization",
                )

                original_bytes = original.read_bytes()

                self.assertEqual(
                    load_scan_artifact(original).integrity_status,
                    ScanIntegrityStatus.VERIFIED,
                )

                # Same generated directory must be rejected.
                with self.assertRaises(FileExistsError):
                    save_evidence_under_parent(
                        snapshot,
                        temporary,
                        "Test Organization",
                    )

            # The second attempt cannot alter existing evidence.
            self.assertEqual(
                original.read_bytes(),
                original_bytes,
            )
            self.assertEqual(
                load_scan_artifact(original).integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )


    def test_saved_evidence_round_trip_verifies_sha256(self):
        from blacklight.core.evidence_save_workflow import (
            save_evidence_under_parent,
        )
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
        )

        # Entirely synthetic evidence. No real machine scan.
        snapshot = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="synthetic-evidence-scan-001",
                machine_id="synthetic-machine-003",
                hostname="TEST-PC",
                started_at="2026-10-02T21:00:00-04:00",
                completed_at="2026-10-02T21:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"TEST-PC\\Tech",
            ),
        )

        original_metadata = snapshot.metadata

        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "blacklight.core.scan_runner.run_scan",
                side_effect=AssertionError(
                    "Saving evidence must never rescan."
                ),
            ):
                saved_path = save_evidence_under_parent(
                    snapshot,
                    temporary,
                    "Test Organization",
                    device_label="Lab Workstation",
                )

            loaded = load_scan_artifact(saved_path)

            # Verify the real stored SHA-256, not a mock.
            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )
            self.assertIsNotNone(loaded.stored_sha256)
            self.assertEqual(
                loaded.stored_sha256,
                loaded.computed_sha256,
            )

            # Evidence identity survives serialization.
            self.assertEqual(
                loaded.scan.metadata.scan_id,
                original_metadata.scan_id,
            )
            self.assertEqual(
                loaded.scan.metadata.machine_id,
                original_metadata.machine_id,
            )

            # Saving cannot alter the original observation.
            self.assertEqual(
                snapshot.metadata,
                original_metadata,
            )

            # No unfinished evidence should remain.
            self.assertFalse(
                saved_path.with_name(
                    "scan.json.partial"
                ).exists()
            )


    def test_tampered_existing_evidence_blocks_another_save(self):
        from blacklight.core.evidence_save_workflow import (
            save_evidence_under_parent,
        )
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
        )

        snapshot = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="synthetic-evidence-integrity-001",
                machine_id="synthetic-machine-integrity-001",
                hostname="TEST-PC",
                started_at="2026-10-02T21:00:00-04:00",
                completed_at="2026-10-02T21:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"TEST-PC\\Tech",
            ),
        )

        with tempfile.TemporaryDirectory() as temporary, patch(
            "blacklight.core.evidence_save_workflow."
            "_run_folder_name",
            side_effect=("scan_first", "scan_second"),
        ):
            first_path = save_evidence_under_parent(
                snapshot,
                temporary,
                "Test Organization",
                device_label="Lab Workstation",
            )

            self.assertEqual(
                load_scan_artifact(first_path).integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )

            # Simulate tampering without updating the stored hash.
            original = first_path.read_text(encoding="utf-8")
            old_value = '"TEST-PC"'
            new_value = '"ALTERED-PC"'

            if original.count(old_value) != 1:
                raise AssertionError(
                    "Expected synthetic hostname not found "
                    "exactly once in serialized evidence."
                )

            tampered = original.replace(
                old_value,
                new_value,
                1,
            )
            first_path.write_text(
                tampered,
                encoding="utf-8",
            )

            self.assertEqual(
                load_scan_artifact(first_path).integrity_status,
                ScanIntegrityStatus.MISMATCH,
            )

            # Reject new evidence until existing evidence
            # integrity has been addressed.
            with self.assertRaisesRegex(
                ValueError,
                "integrity",
            ):
                save_evidence_under_parent(
                    snapshot,
                    temporary,
                    "Test Organization",
                    device_label="Lab Workstation",
                )

            self.assertFalse(
                (
                    first_path.parent.parent
                    / "scan_second"
                ).exists()
            )
            self.assertEqual(
                first_path.read_text(encoding="utf-8"),
                tampered,
            )


if __name__ == "__main__":
    unittest.main()
