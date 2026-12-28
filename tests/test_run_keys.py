import json
import unittest
from unittest.mock import patch

from blacklight.collectors.run_keys import (
    RunKeyCollectorError,
    collect_run_keys,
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
        "Scope": "Machine",
        "KeyName": "Run",
        "ValueName": "Example",
        "ValueData": r"C:\Example.exe",
        "ValueType": "String",
        "RegistryView": "Registry64",
        "UserSid": None,
    }

    data.update(overrides)
    return data


class RunKeyCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_machine_entry_is_converted(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(_entry())
        )

        entry = collect_run_keys()[0]

        self.assertEqual(
            entry.scope,
            "Machine",
        )
        self.assertEqual(
            entry.registry_view,
            "Registry64",
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_expand_string_is_not_modified(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    ValueName="SecurityHealth",
                    ValueData=(
                        r"%windir%\system32"
                        r"\SecurityHealthSystray.exe"
                    ),
                    ValueType="ExpandString",
                )
            )
        )

        entry = collect_run_keys()[0]

        self.assertIn(
            "%windir%",
            entry.value_data,
        )
        self.assertEqual(
            entry.value_type,
            "ExpandString",
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_user_entry_preserves_sid_and_shared_view(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    Scope="User",
                    RegistryView="Shared",
                    UserSid="S-1-5-21-TEST-1001",
                )
            )
        )

        entry = collect_run_keys()[0]

        self.assertEqual(
            entry.user_sid,
            "S-1-5-21-TEST-1001",
        )
        self.assertEqual(
            entry.registry_view,
            "Shared",
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_machine_registry_views_remain_distinct(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                [
                    _entry(
                        RegistryView="Registry64"
                    ),
                    _entry(
                        RegistryView="Registry32",
                        ValueName="Example32",
                    ),
                ]
            )
        )

        entries = collect_run_keys()

        self.assertEqual(
            len(entries),
            2,
        )
        self.assertEqual(
            {
                entry.registry_view
                for entry in entries
            },
            {
                "Registry64",
                "Registry32",
            },
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_default_value_name_can_be_empty(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    ValueName=""
                )
            )
        )

        entry = collect_run_keys()[0]

        self.assertEqual(
            entry.value_name,
            "",
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_machine_entry_with_sid_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    UserSid="S-1-5-21-TEST"
                )
            )
        )

        with self.assertRaises(
            RunKeyCollectorError
        ):
            collect_run_keys()

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_user_entry_without_sid_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                _entry(
                    Scope="User",
                    RegistryView="Shared",
                    UserSid=None,
                )
            )
        )

        with self.assertRaises(
            RunKeyCollectorError
        ):
            collect_run_keys()

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_entries_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                [
                    _entry(
                        ValueName="Zulu"
                    ),
                    _entry(
                        ValueName="Alpha"
                    ),
                ]
            )
        )

        entries = collect_run_keys()

        self.assertEqual(
            entries[0].value_name,
            "Alpha",
        )
        self.assertEqual(
            entries[1].value_name,
            "Zulu",
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value = _result("")

        self.assertEqual(
            collect_run_keys(),
            (),
        )

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_invalid_json_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "not-json"
        )

        with self.assertRaises(
            RunKeyCollectorError
        ):
            collect_run_keys()

    @patch(
        "blacklight.collectors.run_keys.subprocess.run"
    )
    def test_nonzero_exit_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "",
            stderr="Registry query failed",
            returncode=1,
        )

        with self.assertRaisesRegex(
            RunKeyCollectorError,
            "Registry query failed",
        ):
            collect_run_keys()

    @patch(
        "blacklight.collectors.run_keys.subprocess.run",
        side_effect=OSError("missing"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaises(
            RunKeyCollectorError
        ):
            collect_run_keys()


if __name__ == "__main__":
    unittest.main()
