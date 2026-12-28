import unittest

from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


class ListenerExposureTests(unittest.TestCase):
    def test_expected_exposure_values(self):
        self.assertEqual(
            ListenerExposure.LOOPBACK_ONLY.value,
            "Loopback Only",
        )
        self.assertEqual(
            ListenerExposure.ALL_INTERFACES.value,
            "All Interfaces",
        )
        self.assertEqual(
            ListenerExposure.SPECIFIC_INTERFACE.value,
            "Specific Interface",
        )


class ListenerSnapshotTests(unittest.TestCase):
    def test_listener_required_fields_are_stored(self):
        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
        )

        self.assertEqual(listener.local_address, "0.0.0.0")
        self.assertEqual(listener.local_port, 8080)
        self.assertEqual(
            listener.exposure,
            ListenerExposure.ALL_INTERFACES,
        )

    def test_listener_context_is_stored(self):
        listener = ListenerSnapshot(
            local_address="192.168.1.50",
            local_port=443,
            exposure=ListenerExposure.SPECIFIC_INTERFACE,
            process_id=4242,
            process_name="example.exe",
            process_path=r"C:\Program Files\Example\example.exe",
            process_user_sid="S-1-5-21-TEST",
            services=("ExampleService",),
            profiles=("Private",),
            interfaces=("Ethernet",),
        )

        self.assertEqual(listener.process_id, 4242)
        self.assertEqual(listener.process_name, "example.exe")
        self.assertEqual(
            listener.services,
            ("ExampleService",),
        )
        self.assertEqual(listener.profiles, ("Private",))
        self.assertEqual(listener.interfaces, ("Ethernet",))

    def test_listener_context_defaults_are_empty(self):
        listener = ListenerSnapshot(
            local_address="127.0.0.1",
            local_port=9000,
            exposure=ListenerExposure.LOOPBACK_ONLY,
        )

        self.assertIsNone(listener.process_id)
        self.assertIsNone(listener.process_name)
        self.assertIsNone(listener.process_path)
        self.assertIsNone(listener.process_user_sid)
        self.assertEqual(listener.services, ())
        self.assertEqual(listener.profiles, ())
        self.assertEqual(listener.interfaces, ())


if __name__ == "__main__":
    unittest.main()
