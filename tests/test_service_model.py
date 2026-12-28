import unittest

from blacklight.models.service import ServiceSnapshot


class ServiceSnapshotTests(unittest.TestCase):
    def test_required_service_name_is_stored(self):
        service = ServiceSnapshot(
            service_name="ExampleService",
        )

        self.assertEqual(
            service.service_name,
            "ExampleService",
        )

    def test_service_configuration_is_preserved(self):
        service = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Running",
            start_mode="Auto",
            path_name=(
                r'"C:\Program Files\Example\service.exe" '
                r'--service'
            ),
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=4242,
        )

        self.assertEqual(
            service.display_name,
            "Example Service",
        )
        self.assertEqual(
            service.state,
            "Running",
        )
        self.assertEqual(
            service.start_mode,
            "Auto",
        )
        self.assertEqual(
            service.path_name,
            (
                r'"C:\Program Files\Example\service.exe" '
                r'--service'
            ),
        )
        self.assertEqual(
            service.start_name,
            "LocalSystem",
        )
        self.assertEqual(
            service.service_type,
            "Own Process",
        )
        self.assertEqual(
            service.process_id,
            4242,
        )

    def test_stopped_service_can_have_no_process(self):
        service = ServiceSnapshot(
            service_name="StoppedService",
            state="Stopped",
            start_mode="Disabled",
            process_id=None,
        )

        self.assertEqual(
            service.state,
            "Stopped",
        )
        self.assertIsNone(
            service.process_id
        )


if __name__ == "__main__":
    unittest.main()
