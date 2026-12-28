import unittest

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)


def _metadata(
    scan_id,
    *,
    complete=True,
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=(
            "machine-openssh-report-001"
        ),
        hostname="OPENSSH-REPORT-PC",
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
        scan_complete=complete,
        user_account=(
            r"OPENSSH-REPORT-PC\Tech"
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
    *,
    present=False,
    directives=(),
):
    return OpenSshServerConfigSnapshot(
        config_path=(
            r"C:\ProgramData\ssh\sshd_config"
        ),
        present=present,
        directives=directives,
    )


def _fingerprint(
    value="SHA256:example",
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
        metadata=_metadata(
            scan_id,
            complete=not bool(errors),
        ),
        local_groups=(),
        openssh_capabilities=capabilities,
        openssh_server_config=config,
        openssh_authorized_key_locations=(
            locations
        ),
        collection_errors=errors,
    )


def _report(
    baseline,
    current,
):
    return build_comparison_report(
        baseline,
        current,
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == "Remote Access - OpenSSH"
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


class OpenSshComparisonReportTests(
    unittest.TestCase
):
    def test_section_is_present(self):
        document = _report(
            _scan("baseline"),
            _scan("current"),
        )

        self.assertEqual(
            _section(document).title,
            "Remote Access - OpenSSH",
        )

    def test_successful_empty_collections_are_available(
        self,
    ):
        section = _section(
            _report(
                _scan("baseline"),
                _scan("current"),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "OpenSSH capability evidence"
            ],
            "Yes",
        )
        self.assertEqual(
            fields[
                "OpenSSH capability changes"
            ],
            "0",
        )
        self.assertEqual(
            fields[
                "Authorized-key evidence"
            ],
            "Yes",
        )
        self.assertEqual(
            fields[
                "Authorized-key location changes"
            ],
            "0",
        )

    def test_capability_failure_is_unavailable(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
                    errors=(
                        _error(
                            "openssh_capabilities"
                        ),
                    ),
                ),
                _scan(
                    "current",
                    capabilities=(
                        _capability("Installed"),
                    ),
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "OpenSSH capability evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "OpenSSH capability changes"
            ],
            "Unavailable",
        )

    def test_capability_change_preserves_values(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
                    capabilities=(
                        _capability(
                            "NotPresent"
                        ),
                    ),
                ),
                _scan(
                    "current",
                    capabilities=(
                        _capability(
                            "Installed"
                        ),
                    ),
                ),
            )
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Modified",
                    (
                        "OpenSSH.Server"
                        "~~~~0.0.1.0"
                    ),
                    "State",
                    "NotPresent",
                    "Installed",
                ),
            ),
        )

    def test_config_present_change_is_reported(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
                    config=_config(
                        present=False
                    ),
                ),
                _scan(
                    "current",
                    config=_config(
                        present=True
                    ),
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "sshd_config evidence"
            ],
            "Yes",
        )
        self.assertEqual(
            fields[
                "sshd_config changed"
            ],
            "Yes",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    (
                        "Configuration file "
                        "present"
                    ),
                    "False",
                    "True",
                ),
            ),
        )

    def test_config_directives_preserve_content(
        self,
    ):
        baseline_directives = (
            OpenSshConfigDirectiveSnapshot(
                keyword="PasswordAuthentication",
                arguments="yes",
            ),
        )

        current_directives = (
            OpenSshConfigDirectiveSnapshot(
                keyword="PasswordAuthentication",
                arguments="no",
            ),
        )

        section = _section(
            _report(
                _scan(
                    "baseline",
                    config=_config(
                        present=True,
                        directives=(
                            baseline_directives
                        ),
                    ),
                ),
                _scan(
                    "current",
                    config=_config(
                        present=True,
                        directives=(
                            current_directives
                        ),
                    ),
                ),
            )
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Configuration directives",
                    (
                        "PasswordAuthentication "
                        "yes"
                    ),
                    (
                        "PasswordAuthentication "
                        "no"
                    ),
                ),
            ),
        )

    def test_authorized_key_fingerprint_change_is_reported(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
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
                ),
                _scan(
                    "current",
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
                ),
            )
        )

        rows = section.tables[0].rows

        self.assertEqual(
            rows,
            (
                (
                    "Modified",
                    "Administrators",
                    "?",
                    (
                        r"C:\ProgramData\ssh"
                        r"\administrators_authorized_keys"
                    ),
                    "Key fingerprints",
                    (
                        "ED25519 256 "
                        "SHA256:old"
                    ),
                    (
                        "ED25519 256 "
                        "SHA256:new"
                    ),
                ),
            ),
        )

    def test_authorized_key_failure_is_not_removal(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
                    locations=(
                        _location(
                            present=True
                        ),
                    ),
                ),
                _scan(
                    "current",
                    errors=(
                        _error(
                            "openssh_authorized_keys"
                        ),
                    ),
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "Authorized-key evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "Authorized-key location changes"
            ],
            "Unavailable",
        )

        self.assertFalse(
            any(
                table.columns
                and table.columns[0]
                == "Status"
                and any(
                    row[0] == "Removed"
                    for row in table.rows
                )
                for table in section.tables
            )
        )

    def test_missing_config_does_not_hide_capability_change(
        self,
    ):
        section = _section(
            _report(
                _scan(
                    "baseline",
                    capabilities=(
                        _capability(
                            "NotPresent"
                        ),
                    ),
                    config=None,
                ),
                _scan(
                    "current",
                    capabilities=(
                        _capability(
                            "Installed"
                        ),
                    ),
                    config=None,
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "sshd_config evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "sshd_config changed"
            ],
            "Unavailable",
        )
        self.assertEqual(
            fields[
                "OpenSSH capability changes"
            ],
            "1",
        )

    def test_unchanged_available_config_has_no_table(
        self,
    ):
        config = _config(
            present=False
        )

        section = _section(
            _report(
                _scan(
                    "baseline",
                    config=config,
                ),
                _scan(
                    "current",
                    config=config,
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "sshd_config evidence"
            ],
            "Yes",
        )
        self.assertEqual(
            fields[
                "sshd_config changed"
            ],
            "No",
        )

        self.assertEqual(
            section.tables,
            (),
        )


if __name__ == "__main__":
    unittest.main()
