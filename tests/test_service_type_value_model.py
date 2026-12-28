import unittest

from blacklight.models.service import ServiceSnapshot


class ServiceTypeValueModelTests(
    unittest.TestCase
):
    def test_numeric_service_type_is_preserved(self):
        service = ServiceSnapshot(
            service_name="ExampleUserSvc_aadd2",
            service_type="Unknown",
            service_type_value=224,
        )

        self.assertEqual(
            service.service_type_value,
            224,
        )

    def test_numeric_service_type_defaults_none(self):
        service = ServiceSnapshot(
            service_name="LegacyService"
        )

        self.assertIsNone(
            service.service_type_value
        )

    def test_per_user_flag_can_be_derived(self):
        service = ServiceSnapshot(
            service_name="ExampleUserSvc_aadd2",
            service_type_value=240,
        )

        self.assertEqual(
            service.service_type_value & 64,
            64,
        )


if __name__ == "__main__":
    unittest.main()
