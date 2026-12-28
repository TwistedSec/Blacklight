import unittest

from blacklight.models.report_context import ReportContext


class ReportContextTests(unittest.TestCase):
    def test_valid_context_with_badge(self):
        context = ReportContext(
            organization="Example Medical Clinic",
            device_label="Front Desk",
            technician_name="Alex",
            technician_badge="1234",
            technician_badge_not_applicable=False,
        )

        self.assertEqual(
            context.organization,
            "Example Medical Clinic",
        )
        self.assertEqual(
            context.device_label,
            "Front Desk",
        )
        self.assertEqual(
            context.technician_name,
            "Alex",
        )
        self.assertEqual(
            context.technician_badge,
            "1234",
        )
        self.assertFalse(
            context.technician_badge_not_applicable
        )

    def test_valid_context_with_badge_not_applicable(self):
        context = ReportContext(
            organization="Example Medical Clinic",
            device_label="Room 1",
            technician_name="Alex",
            technician_badge="",
            technician_badge_not_applicable=True,
        )

        self.assertIsNone(
            context.technician_badge
        )
        self.assertTrue(
            context.technician_badge_not_applicable
        )

    def test_required_text_fields_cannot_be_blank(self):
        required_fields = (
            "organization",
            "device_label",
            "technician_name",
        )

        for field_name in required_fields:
            with self.subTest(field_name=field_name):
                values = {
                    "organization": "Example Medical Clinic",
                    "device_label": "Front Desk",
                    "technician_name": "Alex",
                    "technician_badge": "1234",
                    "technician_badge_not_applicable": False,
                }

                values[field_name] = "   "

                with self.assertRaises(ValueError):
                    ReportContext(**values)

    def test_validation_errors_use_human_readable_labels(self):
        cases = (
            (
                "organization",
                "Company / Organization / User is required.",
            ),
            (
                "device_label",
                "Device Label / Location is required.",
            ),
            (
                "technician_name",
                "Technician Name is required.",
            ),
        )

        for field_name, expected_message in cases:
            with self.subTest(field_name=field_name):
                values = {
                    "organization": "Example Medical Clinic",
                    "device_label": "Front Desk",
                    "technician_name": "Alex",
                    "technician_badge": "1234",
                    "technician_badge_not_applicable": False,
                }

                values[field_name] = ""

                with self.assertRaisesRegex(
                    ValueError,
                    expected_message,
                ):
                    ReportContext(**values)

    def test_badge_required_when_not_marked_not_applicable(self):
        with self.assertRaises(ValueError):
            ReportContext(
                organization="Example Medical Clinic",
                device_label="Front Desk",
                technician_name="Alex",
                technician_badge="   ",
                technician_badge_not_applicable=False,
            )

    def test_values_are_trimmed(self):
        context = ReportContext(
            organization="  Example Medical Clinic  ",
            device_label="  Front Desk  ",
            technician_name="  Alex  ",
            technician_badge="  1234  ",
            technician_badge_not_applicable=False,
        )

        self.assertEqual(
            context.organization,
            "Example Medical Clinic",
        )
        self.assertEqual(
            context.device_label,
            "Front Desk",
        )
        self.assertEqual(
            context.technician_name,
            "Alex",
        )
        self.assertEqual(
            context.technician_badge,
            "1234",
        )


if __name__ == "__main__":
    unittest.main()
