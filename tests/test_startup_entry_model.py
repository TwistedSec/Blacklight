import unittest

from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)


class StartupEntryModelTests(unittest.TestCase):
    def test_common_shortcut_is_preserved(self):
        entry = StartupEntrySnapshot(
            scope="Common",
            folder_path=(
                r"C:\ProgramData\Microsoft\Windows"
                r"\Start Menu\Programs\Startup"
            ),
            entry_name="Example.lnk",
            entry_path=(
                r"C:\ProgramData\Microsoft\Windows"
                r"\Start Menu\Programs\Startup"
                r"\Example.lnk"
            ),
            extension=".lnk",
            shortcut_target=(
                r"C:\Program Files\Example"
                r"\Example.exe"
            ),
            shortcut_arguments="/silent",
            shortcut_working_directory=(
                r"C:\Program Files\Example"
            ),
        )

        self.assertEqual(
            entry.scope,
            "Common",
        )
        self.assertEqual(
            entry.shortcut_target,
            r"C:\Program Files\Example\Example.exe",
        )
        self.assertIsNone(
            entry.user_sid
        )

    def test_current_user_entry_preserves_sid(self):
        entry = StartupEntrySnapshot(
            scope="CurrentUser",
            folder_path=r"C:\Users\Test\Startup",
            entry_name="Example.cmd",
            entry_path=(
                r"C:\Users\Test\Startup"
                r"\Example.cmd"
            ),
            extension=".cmd",
            user_sid="S-1-5-21-TEST-1001",
        )

        self.assertEqual(
            entry.user_sid,
            "S-1-5-21-TEST-1001",
        )
        self.assertIsNone(
            entry.shortcut_target
        )

    def test_shortcut_and_direct_file_are_distinct(self):
        shortcut = StartupEntrySnapshot(
            scope="Common",
            folder_path=r"C:\Startup",
            entry_name="Example.lnk",
            entry_path=r"C:\Startup\Example.lnk",
            extension=".lnk",
            shortcut_target=r"C:\Example.exe",
        )

        direct = StartupEntrySnapshot(
            scope="Common",
            folder_path=r"C:\Startup",
            entry_name="Example.exe",
            entry_path=r"C:\Startup\Example.exe",
            extension=".exe",
        )

        self.assertNotEqual(
            shortcut,
            direct,
        )

    def test_shortcut_arguments_are_preserved(self):
        entry = StartupEntrySnapshot(
            scope="Common",
            folder_path=r"C:\Startup",
            entry_name="Example.lnk",
            entry_path=r"C:\Startup\Example.lnk",
            extension=".lnk",
            shortcut_target=r"C:\Example.exe",
            shortcut_arguments=(
                "--background --silent"
            ),
        )

        self.assertEqual(
            entry.shortcut_arguments,
            "--background --silent",
        )


if __name__ == "__main__":
    unittest.main()
