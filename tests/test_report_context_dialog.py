import unittest

from PySide6.QtWidgets import QApplication

from blacklight.models.report_context import ReportContext
from blacklight.ui.report_context_dialog import ReportContextDialog


class ReportContextDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.dialog = ReportContextDialog()

    def tearDown(self):
        self.dialog.close()

    def test_dialog_starts_with_expected_fields(self):
        self.assertTrue(
            self.dialog.organization_edit.isEnabled()
        )
        self.assertTrue(
            self.dialog.device_label_edit.isEnabled()
        )
        self.assertTrue(
            self.dialog.technician_name_edit.isEnabled()
        )
        self.assertTrue(
            self.dialog.technician_badge_edit.isEnabled()
        )
        self.assertFalse(
            self.dialog.badge_not_applicable_checkbox.isChecked()
        )

    def test_badge_not_applicable_disables_and_clears_badge(self):
        self.dialog.technician_badge_edit.setText(
            "1234"
        )

        self.dialog.badge_not_applicable_checkbox.setChecked(
            True
        )

        self.assertEqual(
            self.dialog.technician_badge_edit.text(),
            "",
        )
        self.assertFalse(
            self.dialog.technician_badge_edit.isEnabled()
        )

    def test_unchecking_badge_not_applicable_enables_badge(self):
        self.dialog.badge_not_applicable_checkbox.setChecked(
            True
        )
        self.dialog.badge_not_applicable_checkbox.setChecked(
            False
        )

        self.assertTrue(
            self.dialog.technician_badge_edit.isEnabled()
        )

    def test_report_context_returns_validated_model(self):
        self.dialog.organization_edit.setText(
            "Example Medical Clinic"
        )
        self.dialog.device_label_edit.setText(
            "Front Desk"
        )
        self.dialog.technician_name_edit.setText(
            "Alex"
        )
        self.dialog.technician_badge_edit.setText(
            "1234"
        )

        context = self.dialog.report_context()

        self.assertIsInstance(
            context,
            ReportContext,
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

    def test_accept_rejects_invalid_context(self):
        self.dialog.accept()

        self.assertNotEqual(
            self.dialog.result(),
            self.dialog.DialogCode.Accepted,
        )
        self.assertTrue(
            self.dialog.validation_label.text()
        )

    def test_accept_allows_valid_context(self):
        self.dialog.organization_edit.setText(
            "Example Medical Clinic"
        )
        self.dialog.device_label_edit.setText(
            "Front Desk"
        )
        self.dialog.technician_name_edit.setText(
            "Alex"
        )
        self.dialog.technician_badge_edit.setText(
            "1234"
        )

        self.dialog.accept()

        self.assertEqual(
            self.dialog.result(),
            self.dialog.DialogCode.Accepted,
        )
        self.assertEqual(
            self.dialog.report_context().device_label,
            "Front Desk",
        )

    def test_cancel_rejects_dialog(self):
        self.dialog.reject()

        self.assertEqual(
            self.dialog.result(),
            self.dialog.DialogCode.Rejected,
        )

    def test_report_context_preserves_explicit_badge_na(self):
        self.dialog.organization_edit.setText(
            "Example Medical Clinic"
        )
        self.dialog.device_label_edit.setText(
            "Room 1"
        )
        self.dialog.technician_name_edit.setText(
            "Alex"
        )
        self.dialog.badge_not_applicable_checkbox.setChecked(
            True
        )

        context = self.dialog.report_context()

        self.assertIsNone(
            context.technician_badge
        )
        self.assertTrue(
            context.technician_badge_not_applicable
        )


if __name__ == "__main__":
    unittest.main()
