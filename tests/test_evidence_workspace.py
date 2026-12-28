import tempfile
import unittest
from pathlib import Path

from blacklight.core.evidence_workspace import (
    build_baseline_destination,
    build_comparison_destination,
    build_machine_workspace,
    list_workspace_owners,
)


def _synthetic_legacy_scan(machine_id):
    from blacklight.models.scan import ScanMetadata, ScanSnapshot

    return ScanSnapshot(
        metadata=ScanMetadata(
            scan_id="scan-legacy-synthetic-001",
            machine_id=machine_id,
            hostname="TEST-PC",
            started_at="2026-11-10T12:00:00+00:00",
            completed_at="2026-11-10T12:00:01+00:00",
            blacklight_version="1.0.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account=r"TEST-PC\Tech",
        ),
        local_groups=None,
    )


class EvidenceWorkspaceTests(unittest.TestCase):
    def test_build_machine_workspace_uses_owner_and_machine_id(
        self,
    ):
        workspace = build_machine_workspace(
            r"E:\Blacklight Test Evidence",
            "Example IT Services",
            "bl-0123456789abc",
        )

        self.assertEqual(
            workspace,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example IT Services"
                r"\bl-0123456789abc"
            ),
        )

    def test_build_machine_workspace_sanitizes_folder_names(
        self,
    ):
        workspace = build_machine_workspace(
            r"E:\Blacklight Test Evidence",
            "Example: Business",
            "bl:test/id",
        )

        self.assertEqual(
            workspace,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example_ Business"
                r"\bl_test_id"
            ),
        )


    def test_build_baseline_destination_uses_machine_workspace(
        self,
    ):
        destination = build_baseline_destination(
            r"E:\Blacklight Test Evidence",
            "Example Business",
            "bl-test-machine",
        )

        self.assertEqual(
            destination,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example Business"
                r"\bl-test-machine"
                r"\baseline"
            ),
        )

    def test_build_comparison_destination_uses_machine_workspace(
        self,
    ):
        destination = build_comparison_destination(
            r"E:\Blacklight Test Evidence",
            "Example Business",
            "bl-test-machine",
            "2026-11-07T14:30:45-05:00",
        )

        self.assertEqual(
            destination,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example Business"
                r"\bl-test-machine"
                r"\comparison_2026-11-07_143045"
            ),
        )


    def test_list_workspace_owners_returns_existing_owner_folders(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            (root / "Example Business").mkdir()
            (root / "Sample User").mkdir()
            (root / "not-an-owner.txt").write_text("test")

            owners = list_workspace_owners(root)

        self.assertEqual(
            owners,
            (
                "Example Business",
                "Sample User",
            ),
        )

    def test_list_workspace_owners_allows_new_evidence_root(
        self,
    ):
        owners = list_workspace_owners(
            Path("Z:/path/that/does/not/exist")
        )

        self.assertEqual(owners, ())


    def test_find_machine_workspace_survives_label_change(self):
        from blacklight.core.evidence_workspace import (
            find_machine_workspace,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            machine_folder = (
                Path(temp_dir)
                / "Example Business"
                / "Finance"
            )
            machine_folder.mkdir(parents=True)

            (machine_folder / "machine-history.json").write_text(
                '{"machine_id": "bl-test-machine"}',
                encoding="utf-8",
            )

            found = find_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-test-machine",
            )

            self.assertEqual(found, machine_folder)


    def test_find_machine_workspace_finds_legacy_rc1_folder(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            legacy_folder = (
                Path(temp_dir)
                / "Example Business"
                / "bl-legacy-machine"
            )

            baseline_folder = legacy_folder / "baseline"
            baseline_folder.mkdir(parents=True)

            from blacklight.core.baseline_lifecycle import (
                create_baseline_record,
            )
            from blacklight.storage.baseline_file import (
                save_baseline_record,
            )
            from blacklight.storage.scan_file import save_scan

            scan = _synthetic_legacy_scan("bl-legacy-machine")
            record = create_baseline_record(
                scan,
                baseline_id="baseline-legacy-synthetic-001",
                designated_by="Test Technician",
                designated_at="2026-11-10T12:00:02+00:00",
            )

            save_scan(scan, baseline_folder / "scan.json")
            save_baseline_record(
                record,
                baseline_folder / "baseline-record.json",
            )

            from blacklight.core.evidence_workspace import (
                find_machine_workspace,
            )

            found = find_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-legacy-machine",
            )

            self.assertEqual(found, legacy_folder)


    def test_find_machine_workspace_finds_legacy_comparison_only(self):
        from blacklight.core.evidence_workspace import (
            find_machine_workspace,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            legacy_folder = (
                Path(temp_dir)
                / "Example Business"
                / "bl-legacy-machine"
            )

            comparison_folder = (
                legacy_folder
                / "comparison_2026-11-10_120000"
            )
            comparison_folder.mkdir(parents=True)

            from blacklight.storage.scan_file import save_scan

            save_scan(
                _synthetic_legacy_scan("bl-legacy-machine"),
                comparison_folder / "scan.json",
            )
            (comparison_folder / "review.json").write_text(
                "{}",
                encoding="utf-8",
            )

            found = find_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-legacy-machine",
            )

            self.assertEqual(found, legacy_folder)


    def test_find_machine_workspace_rejects_mismatched_scan_identity(self):
        from blacklight.core.evidence_workspace import (
            find_machine_workspace,
        )
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.storage.scan_file import save_scan

        with tempfile.TemporaryDirectory() as temp_dir:
            machine_folder = (
                Path(temp_dir)
                / "Example Business"
                / "bl-expected-machine"
            )
            comparison_folder = (
                machine_folder
                / "comparison_2026-11-10_120000"
            )
            comparison_folder.mkdir(parents=True)

            scan = ScanSnapshot(
                metadata=ScanMetadata(
                    scan_id="scan-synthetic-001",
                    machine_id="bl-different-machine",
                    hostname="TEST-PC",
                    started_at="2026-11-10T12:00:00+00:00",
                    completed_at="2026-11-10T12:00:01+00:00",
                    blacklight_version="1.0.0",
                    windows_name="Windows 11 Pro",
                    windows_version="10.0.26100",
                    windows_build="26100",
                    architecture="AMD64",
                    is_elevated=False,
                    scan_complete=True,
                    user_account=r"TEST-PC\Tech",
                ),
                local_groups=None,
            )

            save_scan(
                scan,
                comparison_folder / "scan.json",
            )

            (comparison_folder / "review.json").write_text(
                "{}",
                encoding="utf-8",
            )

            # A matching folder name cannot override evidence identity.
            with self.assertRaisesRegex(ValueError, "Machine ID"):
                find_machine_workspace(
                    temp_dir,
                    "Example Business",
                    "bl-expected-machine",
                )


    def test_find_machine_workspace_rejects_history_evidence_mismatch(self):
        from blacklight.core.evidence_workspace import (
            find_machine_workspace,
        )
        from blacklight.storage.scan_file import save_scan

        with tempfile.TemporaryDirectory() as temp_dir:
            machine_folder = (
                Path(temp_dir)
                / "Example Business"
                / "Finance"
            )
            comparison_folder = (
                machine_folder
                / "comparison_2026-11-10_120000"
            )
            comparison_folder.mkdir(parents=True)

            (machine_folder / "machine-history.json").write_text(
                '{"machine_id": "bl-expected-machine"}',
                encoding="utf-8",
            )

            # The history claims one identity, but the actual
            # saved evidence belongs to a different machine.
            save_scan(
                _synthetic_legacy_scan("bl-different-machine"),
                comparison_folder / "scan.json",
            )

            (comparison_folder / "review.json").write_text(
                "{}",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "Machine ID"):
                find_machine_workspace(
                    temp_dir,
                    "Example Business",
                    "bl-expected-machine",
                )



    def test_resolve_machine_workspace_uses_device_label(self):
        from blacklight.core.evidence_workspace import (
            resolve_machine_workspace,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = resolve_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-example-machine",
                device_label="Office 01",
                hostname="DESKTOP-EXAMPLE",
            )

            self.assertEqual(
                workspace,
                Path(temp_dir)
                / "Example Business"
                / "Office 01",
            )

            # Resolving a destination must not create or
            # modify evidence directories.
            self.assertFalse(workspace.exists())



    def test_resolver_requires_confirmation_for_changed_label(self):
        import json
        from blacklight.core.evidence_workspace import (
            resolve_machine_workspace,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            original = (
                Path(temp_dir)
                / "Example Business"
                / "Front Desk"
            )
            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                ValueError,
                "confirmation",
            ):
                resolve_machine_workspace(
                    temp_dir,
                    "Example Business",
                    "bl-test-machine",
                    device_label="Finance",
                    hostname="TEST-PC",
                )

            # A rejected reassignment must not alter folders.
            self.assertTrue(original.is_dir())
            self.assertFalse(
                (
                    Path(temp_dir)
                    / "Example Business"
                    / "Finance"
                ).exists()
            )



    def test_resolver_preserves_label_after_hostname_change_without_device_label(self):
        import json
        from blacklight.core.evidence_workspace import (
            resolve_machine_workspace,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            original = (
                Path(temp_dir)
                / "Example Business"
                / "Office 01"
            )
            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            workspace = resolve_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-test-machine",
                device_label="",
                hostname="RENAMED-PC",
            )

            self.assertEqual(workspace, original)
            self.assertTrue(original.is_dir())
            self.assertFalse(
                (original.parent / "RENAMED-PC").exists()
            )



    def test_resolver_preserves_legacy_rc1_workspace(self):
        from blacklight.core.evidence_workspace import (
            resolve_machine_workspace,
        )
        from blacklight.storage.scan_file import save_scan

        with tempfile.TemporaryDirectory() as temp_dir:
            company = Path(temp_dir) / "Example Business"
            legacy = company / "bl-legacy-machine"
            comparison = (
                legacy / "comparison_2026-11-10_120000"
            )
            comparison.mkdir(parents=True)

            save_scan(
                _synthetic_legacy_scan("bl-legacy-machine"),
                comparison / "scan.json",
            )
            (comparison / "review.json").write_text(
                "{}",
                encoding="utf-8",
            )

            workspace = resolve_machine_workspace(
                temp_dir,
                "Example Business",
                "bl-legacy-machine",
                device_label="Office 01",
                hostname="TEST-PC",
            )

            self.assertEqual(workspace, legacy)
            self.assertTrue(
                (comparison / "scan.json").is_file()
            )
            self.assertFalse(
                (company / "Office 01").exists()
            )



    def test_confirmed_relabel_preserves_scan_without_baseline(self):
        import json
        from blacklight.core.evidence_workspace import (
            relabel_machine_workspace,
        )
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
            save_scan,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            company = Path(temp_dir) / "Example Business"
            original = company / "Front Desk"
            updated = company / "Finance"
            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            scan_path = (
                original
                / "scan_2026-11-10_120000"
                / "scan.json"
            )
            scan_path.parent.mkdir()

            save_scan(
                _synthetic_legacy_scan("bl-test-machine"),
                scan_path,
            )
            original_evidence = scan_path.read_bytes()

            # Changing a workstation role must not require
            # creating or replacing a baseline.
            new_workspace = relabel_machine_workspace(
                original,
                machine_id="bl-test-machine",
                new_label="Finance",
                observed_at="2026-12-01T21:23:00-05:00",
                confirmed=True,
            )

            self.assertEqual(new_workspace, updated)
            self.assertFalse(original.exists())
            self.assertFalse((updated / "baseline").exists())

            preserved_scan = (
                updated
                / "scan_2026-11-10_120000"
                / "scan.json"
            )

            self.assertEqual(
                preserved_scan.read_bytes(),
                original_evidence,
            )
            self.assertEqual(
                load_scan_artifact(preserved_scan).integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )

            history = json.loads(
                (updated / "machine-history.json").read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(history["machine_id"], "bl-test-machine")
            self.assertEqual(
                history["label_changes"][-1],
                {
                    "previous_label": "Front Desk",
                    "new_label": "Finance",
                    "observed_at": "2026-12-01T21:23:00-05:00",
                },
            )



    def test_relabel_rejects_wrong_machine_id_when_label_unchanged(self):
        import json
        from blacklight.core.evidence_workspace import (
            relabel_machine_workspace,
        )
        from blacklight.storage.scan_file import save_scan

        with tempfile.TemporaryDirectory() as temp_dir:
            original = (
                Path(temp_dir)
                / "Example Business"
                / "Front Desk"
            )
            original.mkdir(parents=True)

            history_path = original / "machine-history.json"
            history_path.write_text(
                json.dumps({"machine_id": "bl-original-machine"}),
                encoding="utf-8",
            )

            scan_path = original / "scan_001" / "scan.json"
            scan_path.parent.mkdir()

            save_scan(
                _synthetic_legacy_scan("bl-original-machine"),
                scan_path,
            )

            original_history = history_path.read_bytes()
            original_evidence = scan_path.read_bytes()

            with self.assertRaisesRegex(ValueError, "Machine ID"):
                relabel_machine_workspace(
                    original,
                    machine_id="bl-different-machine",
                    new_label="Front Desk",
                    observed_at="2026-12-01T22:40:00-05:00",
                    confirmed=True,
                )

            self.assertEqual(
                history_path.read_bytes(),
                original_history,
            )
            self.assertEqual(
                scan_path.read_bytes(),
                original_evidence,
            )


if __name__ == "__main__":
    unittest.main()
