import unittest

from blacklight.core.change_reference import (
    OPENSSH_AUTHORIZED_KEY_CATEGORY,
    OPENSSH_CAPABILITY_CATEGORY,
    OPENSSH_CONFIG_CATEGORY,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_comparison_investigation_flag,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=(
            "machine-openssh-review-001"
        ),
        hostname="OPENSSH-REVIEW-PC",
        started_at=(
            "2026-10-02T21:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T21:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=(
            r"OPENSSH-REVIEW-PC\Tech"
        ),
    )


def _error(collector):
    return CollectionErrorSnapshot(
        collector=collector,
        error_type="CollectorError",
        message="Collection failed.",
        affects_completeness=True,
    )


def _capability(
    state="NotPresent",
):
    return OpenSshCapabilitySnapshot(
        component="Server",
        capability_name=(
            "OpenSSH.Server~~~~0.0.1.0"
        ),
        state=state,
    )


def _config(
    present=False,
):
    return OpenSshServerConfigSnapshot(
        config_path=(
            r"C:\ProgramData\ssh\sshd_config"
        ),
        present=present,
    )


def _fingerprint(
    value="SHA256:test",
):
    return OpenSshAuthorizedKeyFingerprintSnapshot(
        algorithm="ED25519",
        bits=256,
        fingerprint=value,
    )


def _location(
    *,
    present=False,
    fingerprints=(),
):
    return OpenSshAuthorizedKeyLocationSnapshot(
        scope="Administrators",
        path=(
            r"C:\ProgramData\ssh"
            r"\administrators_authorized_keys"
        ),
        present=present,
        user_sid=None,
        fingerprints=fingerprints,
    )


def _scan(
    scan_id,
    *,
    capabilities=(),
    config=None,
    locations=(),
    errors=(),
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=None,
        openssh_capabilities=capabilities,
        openssh_server_config=config,
        openssh_authorized_key_locations=(
            locations
        ),
        collection_errors=errors,
    )


class OpenSshChangeReferenceTests(
    unittest.TestCase
):
    def test_all_openssh_change_types_have_stable_references(
        self,
    ):
        baseline = _scan(
            "baseline",
            capabilities=(
                _capability("NotPresent"),
            ),
            config=_config(False),
            locations=(
                _location(
                    present=True,
                    fingerprints=(
                        _fingerprint(
                            "SHA256:old"
                        ),
                    ),
                ),
            ),
        )

        current = _scan(
            "current",
            capabilities=(
                _capability("Installed"),
            ),
            config=_config(True),
            locations=(
                _location(
                    present=True,
                    fingerprints=(
                        _fingerprint(
                            "SHA256:new"
                        ),
                    ),
                ),
            ),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertEqual(
            references.openssh_capabilities,
            (
                ChangeReference(
                    category=(
                        OPENSSH_CAPABILITY_CATEGORY
                    ),
                    identity=(
                        "openssh.server~~~~0.0.1.0",
                    ),
                ),
            ),
        )

        self.assertEqual(
            references.openssh_config,
            (
                ChangeReference(
                    category=OPENSSH_CONFIG_CATEGORY,
                    identity=("sshd_config",),
                ),
            ),
        )

        self.assertEqual(
            references.openssh_authorized_keys,
            (
                ChangeReference(
                    category=(
                        OPENSSH_AUTHORIZED_KEY_CATEGORY
                    ),
                    identity=(
                        "administrators",
                        "<none>",
                        (
                            r"c:\programdata\ssh"
                            r"\administrators_authorized_keys"
                        ),
                    ),
                ),
            ),
        )

    def test_unchanged_openssh_channels_are_empty(
        self,
    ):
        capability = _capability()
        config = _config()
        location = _location()

        references = (
            comparison_change_references(
                _scan(
                    "baseline",
                    capabilities=(capability,),
                    config=config,
                    locations=(location,),
                ),
                _scan(
                    "current",
                    capabilities=(capability,),
                    config=config,
                    locations=(location,),
                ),
            )
        )

        self.assertEqual(
            references.openssh_capabilities,
            (),
        )
        self.assertEqual(
            references.openssh_config,
            (),
        )
        self.assertEqual(
            references.openssh_authorized_keys,
            (),
        )

    def test_capability_failure_does_not_block_config_review(
        self,
    ):
        baseline = _scan(
            "baseline",
            config=_config(False),
            errors=(
                _error(
                    "openssh_capabilities"
                ),
            ),
        )

        current = _scan(
            "current",
            capabilities=(
                _capability("Installed"),
            ),
            config=_config(True),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            references.openssh_capabilities
        )

        reference = (
            references.openssh_config[0]
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        updated = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertEqual(
            updated.investigation_count,
            1,
        )

    def test_authorized_key_failure_does_not_block_capability_review(
        self,
    ):
        baseline = _scan(
            "baseline",
            capabilities=(
                _capability("NotPresent"),
            ),
            errors=(
                _error(
                    "openssh_authorized_keys"
                ),
            ),
        )

        current = _scan(
            "current",
            capabilities=(
                _capability("Installed"),
            ),
            locations=(
                _location(present=True),
            ),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            references.openssh_authorized_keys
        )

        reference = (
            references.openssh_capabilities[0]
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        updated = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertEqual(
            updated.investigation_count,
            1,
        )

    def test_stale_authorized_key_reference_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline",
            locations=(
                _location(present=False),
            ),
        )

        current = _scan(
            "current",
            locations=(
                _location(present=True),
            ),
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        stale = ChangeReference(
            category=(
                OPENSSH_AUTHORIZED_KEY_CATEGORY
            ),
            identity=(
                "administrators",
                "<none>",
                r"c:\wrong\authorized_keys",
            ),
        )

        with self.assertRaises(ValueError):
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                stale,
                True,
            )


if __name__ == "__main__":
    unittest.main()
