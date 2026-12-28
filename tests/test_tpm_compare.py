import unittest

from blacklight.core.tpm_compare import compare_tpm
from blacklight.models.tpm import TpmSnapshot


class TpmCompareTests(unittest.TestCase):
    def test_known_tpm_state_changes(self):
        # Fictional TPM observations; no actual TPM operations.
        baseline = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=True,
            restart_pending=False,
            physical_presence_request=0,
        )
        current = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=False,
            restart_pending=False,
            physical_presence_request=5,
        )

        comparison = compare_tpm(baseline, current)

        self.assertEqual(
            comparison.changed_fields,
            ("ready", "physical_presence_request"),
        )
        self.assertEqual(comparison.unavailable_fields, ())

    def test_unknown_tpm_values_are_not_confirmed_changes(self):
        baseline = TpmSnapshot(
            present=False,
            spec_version="2.0",
            ready=None,
            restart_pending=False,
            physical_presence_request=0,
        )
        current = TpmSnapshot(
            present=None,
            spec_version="2.0",
            ready=True,
            restart_pending=False,
            physical_presence_request=None,
        )

        comparison = compare_tpm(baseline, current)

        self.assertEqual(comparison.changed_fields, ())
        self.assertEqual(
            comparison.unavailable_fields,
            (
                "present",
                "ready",
                "physical_presence_request",
            ),
        )


if __name__ == "__main__":
    unittest.main()
