import unittest

from blacklight.core.openssh_compare import (
    compare_openssh_authorized_key_location,
    compare_openssh_authorized_key_location_sets,
    compare_openssh_capability,
    compare_openssh_capability_sets,
    compare_openssh_server_config,
    get_openssh_authorized_key_location_changes,
    get_openssh_capability_changes,
    get_openssh_server_config_change,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)


def _capability(
    state="Installed",
    *,
    name="OpenSSH.Server~~~~0.0.1.0",
    component="Server",
):
    return OpenSshCapabilitySnapshot(
        component=component,
        capability_name=name,
        state=state,
    )


def _fingerprint(
    value,
    *,
    algorithm="ED25519",
    bits=256,
):
    return OpenSshAuthorizedKeyFingerprintSnapshot(
        algorithm=algorithm,
        bits=bits,
        fingerprint=value,
    )


def _location(
    *,
    present=False,
    fingerprints=(),
    path=r"C:\Users\Test\.ssh\authorized_keys",
    scope="User",
    sid="S-1-5-21-TEST-1001",
):
    return OpenSshAuthorizedKeyLocationSnapshot(
        scope=scope,
        path=path,
        present=present,
        user_sid=sid,
        fingerprints=fingerprints,
    )


class OpenSshCompareTests(unittest.TestCase):
    def test_capability_unchanged(self):
        baseline = _capability()
        current = _capability()

        result = compare_openssh_capability(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_capability_state_modified(self):
        result = compare_openssh_capability(
            _capability("NotPresent"),
            _capability("Installed"),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("state",),
        )

    def test_capability_component_modified(self):
        result = compare_openssh_capability(
            _capability(component="Old"),
            _capability(component="Server"),
        )

        self.assertEqual(
            result.changed_fields,
            ("component",),
        )

    def test_capability_identity_mismatch_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "identities must match",
        ):
            compare_openssh_capability(
                _capability(),
                _capability(
                    name="OpenSSH.Client~~~~0.0.1.0"
                ),
            )

    def test_capability_set_tracks_all_statuses(
        self,
    ):
        baseline = (
            _capability(
                "NotPresent",
                name="A",
            ),
            _capability(
                "Installed",
                name="B",
            ),
            _capability(
                "Installed",
                name="C",
            ),
        )

        current = (
            _capability(
                "Installed",
                name="A",
            ),
            _capability(
                "Installed",
                name="B",
            ),
            _capability(
                "Installed",
                name="D",
            ),
        )

        results = compare_openssh_capability_sets(
            baseline,
            current,
        )

        statuses = {
            item.capability_name: item.status
            for item in results
        }

        self.assertEqual(
            statuses["A"],
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            statuses["B"],
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            statuses["C"],
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            statuses["D"],
            ComparisonStatus.ADDED,
        )

    def test_duplicate_capability_rejected(self):
        item = _capability()

        with self.assertRaisesRegex(
            ValueError,
            "Duplicate OpenSSH capability",
        ):
            compare_openssh_capability_sets(
                (item, item),
                (),
            )

    def test_server_config_unchanged(self):
        config = OpenSshServerConfigSnapshot(
            config_path=r"C:\ProgramData\ssh\sshd_config",
            present=False,
        )

        result = compare_openssh_server_config(
            config,
            config,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_server_config_presence_modified(self):
        baseline = OpenSshServerConfigSnapshot(
            config_path=r"C:\ProgramData\ssh\sshd_config",
            present=False,
        )

        current = OpenSshServerConfigSnapshot(
            config_path=r"C:\ProgramData\ssh\sshd_config",
            present=True,
        )

        result = compare_openssh_server_config(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("present",),
        )

    def test_server_config_directives_modified(self):
        baseline = OpenSshServerConfigSnapshot(
            config_path="C:\\sshd_config",
            present=True,
            directives=(
                OpenSshConfigDirectiveSnapshot(
                    keyword="Port",
                    arguments="22",
                ),
            ),
        )

        current = OpenSshServerConfigSnapshot(
            config_path="C:\\sshd_config",
            present=True,
            directives=(
                OpenSshConfigDirectiveSnapshot(
                    keyword="Port",
                    arguments="2222",
                ),
            ),
        )

        result = compare_openssh_server_config(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("directives",),
        )

    def test_server_config_directive_order_matters(
        self,
    ):
        first = OpenSshConfigDirectiveSnapshot(
            keyword="Port",
            arguments="22",
        )
        second = OpenSshConfigDirectiveSnapshot(
            keyword="PasswordAuthentication",
            arguments="no",
        )

        baseline = OpenSshServerConfigSnapshot(
            config_path="C:\\sshd_config",
            present=True,
            directives=(first, second),
        )

        current = OpenSshServerConfigSnapshot(
            config_path="C:\\sshd_config",
            present=True,
            directives=(second, first),
        )

        result = compare_openssh_server_config(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )

    def test_fingerprint_order_is_ignored(self):
        first = _fingerprint("SHA256:AAA")
        second = _fingerprint("SHA256:BBB")

        baseline = _location(
            present=True,
            fingerprints=(first, second),
        )
        current = _location(
            present=True,
            fingerprints=(second, first),
        )

        result = (
            compare_openssh_authorized_key_location(
                baseline,
                current,
            )
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_key_location_presence_modified(self):
        result = (
            compare_openssh_authorized_key_location(
                _location(present=False),
                _location(present=True),
            )
        )

        self.assertEqual(
            result.changed_fields,
            ("present",),
        )

    def test_key_fingerprints_modified(self):
        baseline = _location(
            present=True,
            fingerprints=(
                _fingerprint("SHA256:AAA"),
            ),
        )

        current = _location(
            present=True,
            fingerprints=(
                _fingerprint("SHA256:BBB"),
            ),
        )

        result = (
            compare_openssh_authorized_key_location(
                baseline,
                current,
            )
        )

        self.assertEqual(
            result.changed_fields,
            ("fingerprints",),
        )

    def test_key_location_identity_mismatch_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "identities must match",
        ):
            compare_openssh_authorized_key_location(
                _location(),
                _location(
                    path=r"C:\Other\authorized_keys"
                ),
            )

    def test_key_location_set_added_and_removed(
        self,
    ):
        old = _location(
            path=r"C:\Old\authorized_keys"
        )
        new = _location(
            path=r"C:\New\authorized_keys"
        )

        results = (
            compare_openssh_authorized_key_location_sets(
                (old,),
                (new,),
            )
        )

        statuses = {
            item.path: item.status
            for item in results
        }

        self.assertEqual(
            statuses[old.path],
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            statuses[new.path],
            ComparisonStatus.ADDED,
        )

    def test_duplicate_key_location_rejected(self):
        item = _location()

        with self.assertRaisesRegex(
            ValueError,
            "Duplicate OpenSSH authorized-key",
        ):
            compare_openssh_authorized_key_location_sets(
                (item, item),
                (),
            )

    def test_change_helpers_hide_unchanged(self):
        capability_results = (
            compare_openssh_capability_sets(
                (
                    _capability(
                        "NotPresent",
                        name="A",
                    ),
                    _capability(
                        "Installed",
                        name="B",
                    ),
                ),
                (
                    _capability(
                        "Installed",
                        name="A",
                    ),
                    _capability(
                        "Installed",
                        name="B",
                    ),
                ),
            )
        )

        self.assertEqual(
            len(
                get_openssh_capability_changes(
                    capability_results
                )
            ),
            1,
        )

        location = _location()

        location_results = (
            compare_openssh_authorized_key_location_sets(
                (location,),
                (location,),
            )
        )

        self.assertEqual(
            get_openssh_authorized_key_location_changes(
                location_results
            ),
            (),
        )

        config = OpenSshServerConfigSnapshot(
            config_path="C:\\sshd_config",
            present=False,
        )

        config_result = (
            compare_openssh_server_config(
                config,
                config,
            )
        )

        self.assertIsNone(
            get_openssh_server_config_change(
                config_result
            )
        )


if __name__ == "__main__":
    unittest.main()
