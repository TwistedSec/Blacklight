import unittest

from blacklight.models.run_key import RunKeySnapshot


class RunKeyModelTests(unittest.TestCase):
    def test_machine_run_entry_is_preserved(self):
        entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="SecurityHealth",
            value_data=(
                r"%windir%\system32"
                r"\SecurityHealthSystray.exe"
            ),
            value_type="ExpandString",
            registry_view="Registry64",
        )

        self.assertEqual(
            entry.scope,
            "Machine",
        )
        self.assertEqual(
            entry.registry_view,
            "Registry64",
        )
        self.assertIsNone(
            entry.user_sid
        )

    def test_user_entry_preserves_sid(self):
        entry = RunKeySnapshot(
            scope="User",
            key_name="Run",
            value_name="OneDrive",
            value_data=(
                r'"C:\Program Files\Microsoft OneDrive'
                r'\OneDrive.exe" /background'
            ),
            value_type="String",
            registry_view="Shared",
            user_sid="S-1-5-21-TEST-1001",
        )

        self.assertEqual(
            entry.user_sid,
            "S-1-5-21-TEST-1001",
        )
        self.assertEqual(
            entry.registry_view,
            "Shared",
        )

    def test_run_once_is_distinct_from_run(self):
        run = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="Example",
            value_data=r"C:\Example.exe",
            value_type="String",
            registry_view="Registry64",
        )

        run_once = RunKeySnapshot(
            scope="Machine",
            key_name="RunOnce",
            value_name="Example",
            value_data=r"C:\Example.exe",
            value_type="String",
            registry_view="Registry64",
        )

        self.assertNotEqual(
            run,
            run_once,
        )

    def test_registry_views_are_distinct_evidence(self):
        view64 = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="Example",
            value_data=r"C:\Example.exe",
            value_type="String",
            registry_view="Registry64",
        )

        view32 = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="Example",
            value_data=r"C:\Example.exe",
            value_type="String",
            registry_view="Registry32",
        )

        self.assertNotEqual(
            view64,
            view32,
        )

    def test_raw_expand_string_is_preserved(self):
        entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="SecurityHealth",
            value_data=(
                r"%windir%\system32"
                r"\SecurityHealthSystray.exe"
            ),
            value_type="ExpandString",
            registry_view="Registry64",
        )

        self.assertIn(
            "%windir%",
            entry.value_data,
        )
        self.assertEqual(
            entry.value_type,
            "ExpandString",
        )


if __name__ == "__main__":
    unittest.main()
