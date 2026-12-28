import unittest

from blacklight.models.openssh import (
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)


class OpenSshConfigModelTests(unittest.TestCase):
    def test_absent_config_is_valid_state(self):
        item = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
        )

        self.assertFalse(item.present)
        self.assertEqual(item.directives, ())

    def test_global_directive_is_preserved(self):
        directive = OpenSshConfigDirectiveSnapshot(
            keyword="PasswordAuthentication",
            arguments="no",
        )

        item = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=True,
            directives=(directive,),
        )

        self.assertEqual(
            item.directives[0].keyword,
            "PasswordAuthentication",
        )
        self.assertEqual(
            item.directives[0].arguments,
            "no",
        )

    def test_match_context_is_preserved(self):
        directive = OpenSshConfigDirectiveSnapshot(
            keyword="AuthorizedKeysFile",
            arguments=(
                "__PROGRAMDATA__/ssh/"
                "administrators_authorized_keys"
            ),
            match_condition="Group administrators",
        )

        self.assertEqual(
            directive.match_condition,
            "Group administrators",
        )

    def test_directive_order_is_preserved(self):
        first = OpenSshConfigDirectiveSnapshot(
            keyword="Port",
            arguments="22",
        )
        second = OpenSshConfigDirectiveSnapshot(
            keyword="PasswordAuthentication",
            arguments="no",
        )

        item = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=True,
            directives=(first, second),
        )

        self.assertEqual(
            item.directives,
            (first, second),
        )


if __name__ == "__main__":
    unittest.main()
