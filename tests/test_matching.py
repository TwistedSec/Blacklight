import unittest

from blacklight.core.matching import MatchResult, normalize_path, interface_match, interface_type_constraint_match, local_address_match, normalize_profile_name, package_constraint_match, port_match, profile_match, program_match, protocol_match, remote_scope_is_broad, rule_identity_constraint_match, security_constraint_match, service_match


class ProtocolMatchTests(unittest.TestCase):
    def test_tcp_name_matches(self):
        self.assertEqual(protocol_match("TCP"), MatchResult.MATCH)

    def test_tcp_number_matches(self):
        self.assertEqual(protocol_match("6"), MatchResult.MATCH)

    def test_any_matches(self):
        self.assertEqual(protocol_match("Any"), MatchResult.MATCH)

    def test_any_number_matches(self):
        self.assertEqual(protocol_match("256"), MatchResult.MATCH)

    def test_blank_is_unknown(self):
        self.assertEqual(protocol_match(""), MatchResult.UNKNOWN)

    def test_unknown_is_unknown(self):
        self.assertEqual(protocol_match("Unknown"), MatchResult.UNKNOWN)

    def test_udp_does_not_match(self):
        self.assertEqual(protocol_match("UDP"), MatchResult.NO_MATCH)


class PortMatchTests(unittest.TestCase):
    def test_blank_matches(self):
        self.assertEqual(port_match("", 443), MatchResult.MATCH)

    def test_any_matches(self):
        self.assertEqual(port_match("Any", 443), MatchResult.MATCH)

    def test_wildcard_matches(self):
        self.assertEqual(port_match("*", 443), MatchResult.MATCH)

    def test_exact_port_matches(self):
        self.assertEqual(port_match("443", 443), MatchResult.MATCH)

    def test_wrong_port_does_not_match(self):
        self.assertEqual(port_match("80", 443), MatchResult.NO_MATCH)

    def test_port_list_matches(self):
        self.assertEqual(port_match("80,443,8080", 443), MatchResult.MATCH)

    def test_port_range_matches(self):
        self.assertEqual(port_match("440-450", 443), MatchResult.MATCH)

    def test_port_range_does_not_match(self):
        self.assertEqual(port_match("400-410", 443), MatchResult.NO_MATCH)

    def test_firewall_keyword_is_unknown(self):
        self.assertEqual(port_match("RPC", 443), MatchResult.UNKNOWN)


if __name__ == "__main__":
    unittest.main()


class NormalizePathTests(unittest.TestCase):
    def test_none_returns_none(self):
        self.assertIsNone(normalize_path(None))

    def test_blank_returns_none(self):
        self.assertIsNone(normalize_path(""))

    def test_surrounding_quotes_are_removed(self):
        self.assertEqual(
            normalize_path('"C:\\Windows\\System32\\svchost.exe"'),
            "C:\\Windows\\System32\\svchost.exe",
        )


class NormalizeProfileNameTests(unittest.TestCase):
    def test_domain_authenticated_becomes_domain(self):
        self.assertEqual(
            normalize_profile_name("DomainAuthenticated"),
            "Domain",
        )

    def test_private_is_unchanged(self):
        self.assertEqual(normalize_profile_name("Private"), "Private")

    def test_public_is_unchanged(self):
        self.assertEqual(normalize_profile_name("Public"), "Public")


class ProgramMatchTests(unittest.TestCase):
    def test_blank_rule_matches(self):
        self.assertEqual(
            program_match("", r"C:\Windows\System32\svchost.exe", "svchost"),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            program_match("Any", r"C:\Windows\System32\svchost.exe", "svchost"),
            MatchResult.MATCH,
        )

    def test_wildcard_rule_matches(self):
        self.assertEqual(
            program_match("*", r"C:\Windows\System32\svchost.exe", "svchost"),
            MatchResult.MATCH,
        )

    def test_system_matches_system_process(self):
        self.assertEqual(
            program_match("System", None, "System"),
            MatchResult.MATCH,
        )

    def test_missing_process_path_is_unknown(self):
        self.assertEqual(
            program_match(r"C:\Example\app.exe", None, "app"),
            MatchResult.UNKNOWN,
        )

    def test_unavailable_process_path_is_unknown(self):
        self.assertEqual(
            program_match(r"C:\Example\app.exe", "Unavailable", "app"),
            MatchResult.UNKNOWN,
        )

    def test_access_denied_process_path_is_unknown(self):
        self.assertEqual(
            program_match(
                r"C:\Example\app.exe",
                "Access denied or unavailable",
                "app",
            ),
            MatchResult.UNKNOWN,
        )

    def test_exact_path_matches_case_insensitively(self):
        self.assertEqual(
            program_match(
                r"C:\PROGRAM FILES\Example\App.exe",
                r"C:\Program Files\Example\App.exe",
                "App",
            ),
            MatchResult.MATCH,
        )

    def test_comma_separated_program_list_matches(self):
        self.assertEqual(
            program_match(
                r"C:\One.exe,C:\Two.exe",
                r"C:\Two.exe",
                "Two",
            ),
            MatchResult.MATCH,
        )

    def test_wildcard_path_matches(self):
        self.assertEqual(
            program_match(
                r"C:\Program Files\Example\*.exe",
                r"C:\Program Files\Example\App.exe",
                "App",
            ),
            MatchResult.MATCH,
        )

    def test_different_path_does_not_match(self):
        self.assertEqual(
            program_match(
                r"C:\Example\One.exe",
                r"C:\Example\Two.exe",
                "Two",
            ),
            MatchResult.NO_MATCH,
        )


    def test_missing_path_with_different_executable_name_is_no_match(self):
        self.assertEqual(
            program_match(
                r"C:\Program Files\Example\other.exe",
                None,
                "svchost",
            ),
            MatchResult.NO_MATCH,
        )

    def test_missing_path_with_matching_executable_name_stays_unknown(self):
        self.assertEqual(
            program_match(
                r"C:\Windows\System32\svchost.exe",
                None,
                "svchost",
            ),
            MatchResult.UNKNOWN,
        )

    def test_missing_path_with_wildcard_program_stays_unknown(self):
        self.assertEqual(
            program_match(
                r"C:\Windows\System32\*.exe",
                None,
                "svchost",
            ),
            MatchResult.UNKNOWN,
        )

    def test_missing_path_with_possible_name_in_program_list_stays_unknown(self):
        self.assertEqual(
            program_match(
                r"C:\Example\other.exe,C:\Windows\System32\svchost.exe",
                None,
                "svchost",
            ),
            MatchResult.UNKNOWN,
        )

    def test_missing_path_with_only_different_program_names_is_no_match(self):
        self.assertEqual(
            program_match(
                r"C:\Example\one.exe,C:\Example\two.exe",
                None,
                "svchost",
            ),
            MatchResult.NO_MATCH,
        )


class ServiceMatchTests(unittest.TestCase):
    def test_blank_rule_matches(self):
        self.assertEqual(
            service_match("", ["LanmanServer"]),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            service_match("Any", ["LanmanServer"]),
            MatchResult.MATCH,
        )

    def test_wildcard_matches(self):
        self.assertEqual(
            service_match("*", ["LanmanServer"]),
            MatchResult.MATCH,
        )

    def test_missing_listener_services_is_unknown(self):
        self.assertEqual(
            service_match("LanmanServer", None),
            MatchResult.UNKNOWN,
        )

    def test_empty_listener_services_is_unknown(self):
        self.assertEqual(
            service_match("LanmanServer", []),
            MatchResult.UNKNOWN,
        )

    def test_exact_service_matches(self):
        self.assertEqual(
            service_match("LanmanServer", ["LanmanServer"]),
            MatchResult.MATCH,
        )

    def test_service_match_is_case_insensitive(self):
        self.assertEqual(
            service_match("lanmanserver", ["LanmanServer"]),
            MatchResult.MATCH,
        )

    def test_comma_separated_services_match(self):
        self.assertEqual(
            service_match(
                "Spooler,LanmanServer,W32Time",
                ["LanmanServer"],
            ),
            MatchResult.MATCH,
        )

    def test_different_service_does_not_match(self):
        self.assertEqual(
            service_match("Spooler", ["LanmanServer"]),
            MatchResult.NO_MATCH,
        )


class ProfileMatchTests(unittest.TestCase):
    def test_blank_rule_matches(self):
        self.assertEqual(
            profile_match("", ["Private"]),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            profile_match("Any", ["Private"]),
            MatchResult.MATCH,
        )

    def test_missing_listener_profiles_is_unknown(self):
        self.assertEqual(
            profile_match("Private", None),
            MatchResult.UNKNOWN,
        )

    def test_empty_listener_profiles_is_unknown(self):
        self.assertEqual(
            profile_match("Private", []),
            MatchResult.UNKNOWN,
        )

    def test_exact_profile_matches(self):
        self.assertEqual(
            profile_match("Private", ["Private"]),
            MatchResult.MATCH,
        )

    def test_profile_match_is_case_insensitive(self):
        self.assertEqual(
            profile_match("private", ["Private"]),
            MatchResult.MATCH,
        )

    def test_domain_authenticated_normalizes_to_domain(self):
        self.assertEqual(
            profile_match("Domain", ["DomainAuthenticated"]),
            MatchResult.MATCH,
        )

    def test_comma_separated_profiles_match(self):
        self.assertEqual(
            profile_match("Domain,Private", ["Private"]),
            MatchResult.MATCH,
        )

    def test_different_profile_does_not_match(self):
        self.assertEqual(
            profile_match("Public", ["Private"]),
            MatchResult.NO_MATCH,
        )


class LocalAddressMatchTests(unittest.TestCase):
    def test_blank_rule_matches(self):
        self.assertEqual(
            local_address_match("", "192.168.1.10", []),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            local_address_match("Any", "192.168.1.10", []),
            MatchResult.MATCH,
        )

    def test_wildcard_matches(self):
        self.assertEqual(
            local_address_match("*", "192.168.1.10", []),
            MatchResult.MATCH,
        )

    def test_exact_listener_address_matches(self):
        self.assertEqual(
            local_address_match(
                "192.168.1.10",
                "192.168.1.10",
                ["192.168.1.10"],
            ),
            MatchResult.MATCH,
        )

    def test_wildcard_listener_matches_system_address(self):
        self.assertEqual(
            local_address_match(
                "192.168.1.10",
                "0.0.0.0",
                ["192.168.1.10"],
            ),
            MatchResult.MATCH,
        )

    def test_ipv6_wildcard_matches_system_address(self):
        self.assertEqual(
            local_address_match(
                "fe80::1",
                "::",
                ["fe80::1"],
            ),
            MatchResult.MATCH,
        )

    def test_wildcard_listener_without_system_match_does_not_match(self):
        self.assertEqual(
            local_address_match(
                "192.168.1.10",
                "0.0.0.0",
                ["10.0.0.5"],
            ),
            MatchResult.NO_MATCH,
        )

    def test_different_exact_address_does_not_match(self):
        self.assertEqual(
            local_address_match(
                "10.0.0.5",
                "192.168.1.10",
                ["192.168.1.10"],
            ),
            MatchResult.NO_MATCH,
        )

    def test_subnet_is_unknown(self):
        self.assertEqual(
            local_address_match(
                "192.168.1.0/24",
                "192.168.1.10",
                ["192.168.1.10"],
            ),
            MatchResult.UNKNOWN,
        )

    def test_local_subnet_keyword_is_unknown(self):
        self.assertEqual(
            local_address_match(
                "LocalSubnet",
                "192.168.1.10",
                ["192.168.1.10"],
            ),
            MatchResult.UNKNOWN,
        )

class InterfaceMatchTests(unittest.TestCase):
    def test_blank_rule_matches(self):
        self.assertEqual(
            interface_match("", ["Ethernet"]),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            interface_match("Any", ["Ethernet"]),
            MatchResult.MATCH,
        )

    def test_wildcard_matches(self):
        self.assertEqual(
            interface_match("*", ["Ethernet"]),
            MatchResult.MATCH,
        )

    def test_missing_listener_interfaces_is_unknown(self):
        self.assertEqual(
            interface_match("Ethernet", None),
            MatchResult.UNKNOWN,
        )

    def test_empty_listener_interfaces_is_unknown(self):
        self.assertEqual(
            interface_match("Ethernet", []),
            MatchResult.UNKNOWN,
        )

    def test_exact_interface_matches(self):
        self.assertEqual(
            interface_match("Ethernet", ["Ethernet"]),
            MatchResult.MATCH,
        )

    def test_interface_match_is_case_insensitive(self):
        self.assertEqual(
            interface_match("ethernet", ["Ethernet"]),
            MatchResult.MATCH,
        )

    def test_comma_separated_interfaces_match(self):
        self.assertEqual(
            interface_match(
                "Wi-Fi,Ethernet",
                ["Ethernet"],
            ),
            MatchResult.MATCH,
        )

    def test_different_interface_does_not_match(self):
        self.assertEqual(
            interface_match("Wi-Fi", ["Ethernet"]),
            MatchResult.NO_MATCH,
        )



class SecurityConstraintMatchTests(unittest.TestCase):
    def test_no_constraints_matches(self):
        self.assertEqual(
            security_constraint_match(None, None, None, None, None, None),
            MatchResult.MATCH,
        )

    def test_not_required_authentication_matches(self):
        self.assertEqual(
            security_constraint_match(
                "NotRequired", None, None, None, None, None
            ),
            MatchResult.MATCH,
        )

    def test_required_authentication_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                "Required", None, None, None, None, None
            ),
            MatchResult.UNKNOWN,
        )

    def test_required_encryption_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                None, "Required", None, None, None, None
            ),
            MatchResult.UNKNOWN,
        )

    def test_local_user_constraint_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                None, None, "DOMAIN\\User", None, None, None
            ),
            MatchResult.UNKNOWN,
        )

    def test_remote_user_constraint_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                None, None, None, "DOMAIN\\User", None, None
            ),
            MatchResult.UNKNOWN,
        )

    def test_remote_machine_constraint_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                None, None, None, None, "DOMAIN\\PC01$", None
            ),
            MatchResult.UNKNOWN,
        )

    def test_any_identity_constraints_match(self):
        self.assertEqual(
            security_constraint_match(
                None, None, "Any", "*", "Any", None
            ),
            MatchResult.MATCH,
        )

    def test_override_block_rules_true_is_unknown(self):
        self.assertEqual(
            security_constraint_match(
                None, None, None, None, None, "True"
            ),
            MatchResult.UNKNOWN,
        )

    def test_override_block_rules_false_matches(self):
        self.assertEqual(
            security_constraint_match(
                None, None, None, None, None, "False"
            ),
            MatchResult.MATCH,
        )


class PackageConstraintMatchTests(unittest.TestCase):
    def test_no_package_constraints_matches(self):
        self.assertEqual(
            package_constraint_match(None, None, r"C:\Example\App.exe", None),
            MatchResult.MATCH,
        )

    def test_any_package_without_family_matches(self):
        self.assertEqual(
            package_constraint_match("Any", None, r"C:\Example\App.exe", None),
            MatchResult.MATCH,
        )

    def test_wildcard_package_without_family_matches(self):
        self.assertEqual(
            package_constraint_match("*", None, r"C:\Example\App.exe", None),
            MatchResult.MATCH,
        )

    def test_family_with_missing_process_path_is_unknown(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "Example.App_123",
                None,
                {"Example.App_123": [r"C:\Program Files\WindowsApps\Example"]},
            ),
            MatchResult.UNKNOWN,
        )

    def test_unavailable_process_path_is_unknown(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "Example.App_123",
                "Unavailable",
                {"Example.App_123": [r"C:\Program Files\WindowsApps\Example"]},
            ),
            MatchResult.UNKNOWN,
        )

    def test_unknown_package_family_is_unknown(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "Example.App_123",
                r"C:\Program Files\WindowsApps\Example\App.exe",
                {},
            ),
            MatchResult.UNKNOWN,
        )

    def test_package_family_lookup_is_case_insensitive(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "example.app_123",
                r"C:\Program Files\WindowsApps\Example\App.exe",
                {
                    "Example.App_123": [
                        r"C:\Program Files\WindowsApps\Example"
                    ]
                },
            ),
            MatchResult.MATCH,
        )

    def test_process_inside_install_location_matches(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "Example.App_123",
                r"C:\Program Files\WindowsApps\Example\bin\App.exe",
                {
                    "Example.App_123": [
                        r"C:\Program Files\WindowsApps\Example"
                    ]
                },
            ),
            MatchResult.MATCH,
        )

    def test_process_outside_install_location_does_not_match(self):
        self.assertEqual(
            package_constraint_match(
                None,
                "Example.App_123",
                r"C:\Other\App.exe",
                {
                    "Example.App_123": [
                        r"C:\Program Files\WindowsApps\Example"
                    ]
                },
            ),
            MatchResult.NO_MATCH,
        )

    def test_raw_package_without_family_is_unknown(self):
        self.assertEqual(
            package_constraint_match(
                "S-1-15-2-12345",
                None,
                r"C:\Example\App.exe",
                None,
            ),
            MatchResult.UNKNOWN,
        )


class RuleIdentityConstraintMatchTests(unittest.TestCase):
    def test_blank_owner_matches(self):
        self.assertEqual(
            rule_identity_constraint_match("", "S-1-5-21-123"),
            MatchResult.MATCH,
        )

    def test_none_owner_matches(self):
        self.assertEqual(
            rule_identity_constraint_match(None, "S-1-5-21-123"),
            MatchResult.MATCH,
        )

    def test_missing_process_sid_is_unknown(self):
        self.assertEqual(
            rule_identity_constraint_match("S-1-5-21-123", None),
            MatchResult.UNKNOWN,
        )

    def test_blank_process_sid_is_unknown(self):
        self.assertEqual(
            rule_identity_constraint_match("S-1-5-21-123", ""),
            MatchResult.UNKNOWN,
        )

    def test_unavailable_process_sid_is_unknown(self):
        self.assertEqual(
            rule_identity_constraint_match(
                "S-1-5-21-123",
                "Unavailable",
            ),
            MatchResult.UNKNOWN,
        )

    def test_matching_sid_matches(self):
        self.assertEqual(
            rule_identity_constraint_match(
                "S-1-5-21-123",
                "S-1-5-21-123",
            ),
            MatchResult.MATCH,
        )

    def test_matching_sid_is_case_insensitive(self):
        self.assertEqual(
            rule_identity_constraint_match(
                "S-1-5-21-ABC",
                "s-1-5-21-abc",
            ),
            MatchResult.MATCH,
        )

    def test_different_sid_does_not_match(self):
        self.assertEqual(
            rule_identity_constraint_match(
                "S-1-5-21-123",
                "S-1-5-21-456",
            ),
            MatchResult.NO_MATCH,
        )


class InterfaceTypeConstraintMatchTests(unittest.TestCase):
    def test_none_matches(self):
        self.assertEqual(
            interface_type_constraint_match(None),
            MatchResult.MATCH,
        )

    def test_blank_matches(self):
        self.assertEqual(
            interface_type_constraint_match(""),
            MatchResult.MATCH,
        )

    def test_any_matches(self):
        self.assertEqual(
            interface_type_constraint_match("Any"),
            MatchResult.MATCH,
        )

    def test_wildcard_matches(self):
        self.assertEqual(
            interface_type_constraint_match("*"),
            MatchResult.MATCH,
        )

    def test_wired_is_unknown(self):
        self.assertEqual(
            interface_type_constraint_match("Wired"),
            MatchResult.UNKNOWN,
        )

    def test_wireless_is_unknown(self):
        self.assertEqual(
            interface_type_constraint_match("Wireless"),
            MatchResult.UNKNOWN,
        )

    def test_remote_access_is_unknown(self):
        self.assertEqual(
            interface_type_constraint_match("RemoteAccess"),
            MatchResult.UNKNOWN,
        )


class RemoteScopeIsBroadTests(unittest.TestCase):
    def test_none_is_broad(self):
        self.assertTrue(remote_scope_is_broad(None))

    def test_blank_is_broad(self):
        self.assertTrue(remote_scope_is_broad(""))

    def test_any_is_broad(self):
        self.assertTrue(remote_scope_is_broad("Any"))

    def test_wildcard_is_broad(self):
        self.assertTrue(remote_scope_is_broad("*"))

    def test_specific_address_is_not_broad(self):
        self.assertFalse(remote_scope_is_broad("192.168.1.10"))

    def test_subnet_is_not_broad(self):
        self.assertFalse(remote_scope_is_broad("192.168.1.0/24"))


class SecurityConstraintBooleanTests(unittest.TestCase):
    def test_override_block_rules_true_boolean_is_unknown(self):
        result = security_constraint_match(
            authentication=None,
            encryption=None,
            local_user=None,
            remote_user=None,
            remote_machine=None,
            override_block_rules=True,
        )

        self.assertEqual(result, MatchResult.UNKNOWN)

    def test_override_block_rules_false_boolean_matches(self):
        result = security_constraint_match(
            authentication=None,
            encryption=None,
            local_user=None,
            remote_user=None,
            remote_machine=None,
            override_block_rules=False,
        )

        self.assertEqual(result, MatchResult.MATCH)
