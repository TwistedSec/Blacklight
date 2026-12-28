import unittest

from blacklight.core.comparison_date_order import (
    is_reversed_comparison_order,
)


class ComparisonDateOrderTests(unittest.TestCase):

    def test_newer_baseline_triggers_warning(self):
        self.assertTrue(
            is_reversed_comparison_order(
                "2026-10-18T20:00:00-04:00",
                "2026-10-05T20:00:00-04:00",
            )
        )

    def test_correct_order_does_not_warn(self):
        self.assertFalse(
            is_reversed_comparison_order(
                "2026-10-05T20:00:00-04:00",
                "2026-10-18T20:00:00-04:00",
            )
        )

    def test_equal_instants_do_not_warn(self):
        self.assertFalse(
            is_reversed_comparison_order(
                "2026-11-01T01:30:00-04:00",
                "2026-11-01T00:30:00-05:00",
            )
        )

    def test_timezone_offsets_are_respected(self):
        self.assertTrue(
            is_reversed_comparison_order(
                "2026-11-01T01:30:00-05:00",
                "2026-11-01T01:45:00-04:00",
            )
        )

    def test_invalid_or_missing_dates_do_not_warn(self):
        for baseline, current in (
            ("", "2026-10-05T20:00:00-04:00"),
            ("invalid", "2026-10-05T20:00:00-04:00"),
            (
                "2026-10-18T20:00:00",
                "2026-10-05T20:00:00-04:00",
            ),
        ):
            with self.subTest(
                baseline=baseline,
                current=current,
            ):
                self.assertFalse(
                    is_reversed_comparison_order(
                        baseline,
                        current,
                    )
                )
