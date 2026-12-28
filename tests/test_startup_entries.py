import json
import unittest
from unittest.mock import patch

from blacklight.collectors.startup_entries import (
    StartupEntryCollectorError,
    collect_startup_entries,
)


def _result(
    stdout="",
    *,
    stderr="",
    returncode=0,
):
    class Result:
        pass

    result = Result()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode

    return result


def _entry(**overrides):
    data = {
        "Scope": "Common",
        "FolderPath": r"C:\ProgramData\Startup",
        "EntryName": "Example.lnk",
        "EntryPath": (
            r"C:\ProgramData\Startup\Example.lnk"
        ),
        "Extension": ".lnk",
        "UserSid": None,
        "ShortcutTarget": r"C:\Example.exe",
        "ShortcutArguments": None,
        "ShortcutWorkingDirectory": None,
    }

    data.update(overrides)
    return data


class StartupEntryCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_common_shortcut_is_converted(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(_entry())
        )

        entry = collect_startup_entries()[0]

        self.assertEqual(
            entry.scope,
            "Common",
        )
        self.assertEqual(
            entry.shortcut_target,
            r"C:\Example.exe",
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_shortcut_fields_are_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    ShortcutArguments="/silent",
                    ShortcutWorkingDirectory=(
                        r"C:\Example"
                    ),
                )
            )
        )

        entry = collect_startup_entries()[0]

        self.assertEqual(
            entry.shortcut_arguments,
            "/silent",
        )
        self.assertEqual(
            entry.shortcut_working_directory,
            r"C:\Example",
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_direct_file_has_no_shortcut_fields(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    EntryName="Example.cmd",
                    EntryPath=(
                        r"C:\ProgramData\Startup"
                        r"\Example.cmd"
                    ),
                    Extension=".cmd",
                    ShortcutTarget=None,
                )
            )
        )

        entry = collect_startup_entries()[0]

        self.assertEqual(
            entry.extension,
            ".cmd",
        )
        self.assertIsNone(
            entry.shortcut_target
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_current_user_entry_preserves_sid(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    Scope="CurrentUser",
                    FolderPath=r"C:\Users\Test\Startup",
                    EntryPath=(
                        r"C:\Users\Test\Startup"
                        r"\Example.lnk"
                    ),
                    UserSid="S-1-5-21-TEST-1001",
                )
            )
        )

        entry = collect_startup_entries()[0]

        self.assertEqual(
            entry.user_sid,
            "S-1-5-21-TEST-1001",
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_current_user_without_sid_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    Scope="CurrentUser",
                    UserSid=None,
                )
            )
        )

        with self.assertRaises(
            StartupEntryCollectorError
        ):
            collect_startup_entries()

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_common_entry_with_sid_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    UserSid="S-1-5-21-TEST",
                )
            )
        )

        with self.assertRaises(
            StartupEntryCollectorError
        ):
            collect_startup_entries()

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_unknown_scope_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    Scope="Unknown"
                )
            )
        )

        with self.assertRaises(
            StartupEntryCollectorError
        ):
            collect_startup_entries()

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_entries_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                [
                    _entry(
                        EntryName="Zulu.lnk",
                        EntryPath=(
                            r"C:\ProgramData\Startup"
                            r"\Zulu.lnk"
                        ),
                    ),
                    _entry(
                        EntryName="Alpha.lnk",
                        EntryPath=(
                            r"C:\ProgramData\Startup"
                            r"\Alpha.lnk"
                        ),
                    ),
                ]
            )
        )

        entries = collect_startup_entries()

        self.assertEqual(
            entries[0].entry_name,
            "Alpha.lnk",
        )
        self.assertEqual(
            entries[1].entry_name,
            "Zulu.lnk",
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value = _result("")

        self.assertEqual(
            collect_startup_entries(),
            (),
        )

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_invalid_json_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "not-json"
        )

        with self.assertRaises(
            StartupEntryCollectorError
        ):
            collect_startup_entries()

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run"
    )
    def test_nonzero_exit_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "",
            stderr="Startup query failed",
            returncode=1,
        )

        with self.assertRaisesRegex(
            StartupEntryCollectorError,
            "Startup query failed",
        ):
            collect_startup_entries()

    @patch(
        "blacklight.collectors.startup_entries."
        "subprocess.run",
        side_effect=OSError("missing"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaises(
            StartupEntryCollectorError
        ):
            collect_startup_entries()


if __name__ == "__main__":
    unittest.main()
