# Blacklight

**Windows Post-Compromise Auditing and Evidence Collection**

Blacklight is an open-source Windows security auditing application designed to assist IT professionals, cybersecurity practitioners, and system administrators in examining, documenting, and comparing system state.

Developed by Paul Planchon under TwistedSec, Blacklight began in August 2026 following a real-world incident involving a compromised laptop. The goal was to develop a practical tool for documenting system configuration, establishing baselines, identifying changes, and preserving collected evidence for further investigation.

## Design Philosophy

Blacklight is developed around the principle of quality over quantity.

Its primary objectives are:

- Read-only collection of system configuration information.
- Local-first processing with no cloud dependency.
- Preservation and integrity verification of collected evidence.
- Repeatable and traceable system comparisons.
- Clear reporting that supports professional interpretation.
- Explicit identification of incomplete or unavailable evidence.
- Reliability, transparency, and maintainability.

Blacklight is intended to complement existing security and digital forensic tools, not replace them.

## Local-First Architecture and Privacy

Blacklight is designed to operate locally without requiring an internet connection, cloud account, external server, or hosted processing service.

System collection, evidence analysis, integrity verification, baseline comparisons, and report generation are performed on the local computer. Evidence is saved to operator-selected destinations rather than automatically transmitted to an external service.

This architecture was intentionally developed with privacy and security in mind, giving the operator control over collected information and its storage.

## Evidence Collection Capabilities

Blacklight collects information across multiple Windows security domains.

| Security Domain | Collected Evidence |
| --- | --- |
| Platform Security | Platform firmware, TPM, virtualization, virtualization-based security (VBS), and Wake-on-LAN |
| Network Exposure | TCP listeners, system IP addresses, and network connection profiles |
| Windows Firewall | Firewall rules and firewall profile configuration |
| Services and Persistence | Windows services, scheduled tasks, registry run keys, startup entries, and WMI event subscriptions |
| Remote Access | RDP, OpenSSH capabilities and configuration, authorized key locations, WinRM, and PowerShell remoting |
| Privileged Access | Local groups and group memberships |
| System Context | Machine identity, Windows version, architecture, and collection context |
| Application Correlation | Package installation locations |

Collection results are dependent on operating system configuration, permissions, and the availability of individual Windows components.

An unavailable or uncollected observation must not automatically be interpreted as confirmation that a technology is absent or disabled.

## Investigation Workflows

Blacklight provides four primary investigation workflows.

See the [operator guide](HOW-TO.md) for step-by-step instructions.

### Evidence Scan

Collect and review the current system state without requiring an existing baseline. Evidence can be independently saved as a JSON scan artifact and documented through PDF reporting.

### Baseline Scan

Establish a documented reference point for future investigations and comparisons.

A baseline represents the observed state of a system at the time of collection. It does not independently establish that the system is trustworthy or free from compromise.

### Scan Against Baseline

Collect the current system state and compare it against an established baseline.

This workflow assists with identifying configuration changes that may require additional investigation.

### Compare Saved Scans

Compare previously collected scan artifacts without performing another live collection.

This supports retrospective analysis and review of changes between documented system states.

## Evidence Integrity and Traceability

Blacklight stores scan evidence in structured JSON artifacts containing collection metadata, system observations, and collection errors.

Metadata includes:

- Unique scan and machine identifiers.
- Hostname.
- Collection start and completion timestamps.
- Windows version, build, and architecture.
- Blacklight and scan-format versions.
- Elevation and collection completion status.

Newly saved scan artifacts contain a SHA-256 hash calculated from the canonicalized evidence payload.

When an artifact is reopened, Blacklight recalculates the hash and determines its integrity status.

| Integrity Status | Description |
| --- | --- |
| Verified | The stored and recalculated hashes match. |
| Mismatch | The stored and recalculated hashes differ. |
| Unverified | No stored hash is available for verification. |

Evidence organization uses machine identity to help preserve established workstation history even when a hostname changes.

Timestamped evidence directories and controlled save workflows help prevent accidental replacement of previously collected evidence.

These integrity mechanisms support evidence preservation and traceability but do not replace digital signatures, independent evidence authentication, or established chain-of-custody procedures.

## Reporting

Blacklight supports reporting for:

- Standalone evidence scans.
- Current system state.
- Baseline scans.
- Previously saved scans.
- System comparison results.

PDF export allows findings and observations to be documented for review, investigation, or internal recordkeeping.

## System Requirements

| Component | Requirement |
| --- | --- |
| Operating System | Windows 10 and Windows 11 workstations |
| Packaged Release | Windows x64 |
| Source Development | Python 3.14 |
| Graphical Interface | PySide6 6.11.2 |
| Packaging | PyInstaller 6.22.3 |

Validated on Windows 11 and Windows 10 Pro 22H2 (build 19045) during release testing. Windows Server is outside the supported operating system scope.

Blacklight may be run without administrative privileges, but some evidence may require elevated access. Use appropriate authorization and review collection errors before interpreting results.

## Installation

### Prebuilt Windows Release

1. Download the Windows release package from the GitHub Releases section.
2. Extract the complete application archive.
3. Open the extracted Blacklight directory.
4. Launch Blacklight.exe.

Keep the accompanying runtime files and directories intact.

### Running from Source

Clone or download the repository and open PowerShell in the project directory.

Create and activate a Python virtual environment:

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1

Install the required dependencies:

    python -m pip install -r requirements.txt

Launch Blacklight:

    python -m blacklight.main

## Building from Source

The repository includes the PyInstaller specification used to build the Windows GUI distribution.

Install the tested packaging dependencies:

    python -m pip install PyInstaller==6.22.3 pyinstaller-hooks-contrib==2026.8

Build the application:

    python -m PyInstaller --clean --noconfirm Blacklight.spec

The packaged application will be located in the dist/Blacklight directory.

Builds should be performed from a non-administrator terminal.

## Testing

Blacklight uses Python's unittest framework for automated regression testing.

Run the complete test suite from the repository root:

    python -m unittest discover -s tests

The public v1.0 source tree passed 1,654 automated tests during release preparation.

## Limitations

Blacklight is a system auditing and documentation application.

It is not:

- An antivirus or endpoint detection and response platform.
- An automated malware removal or remediation tool.
- A forensic disk imaging or memory acquisition utility.
- An independent guarantee that a system is trustworthy or uncompromised.

A detected change is not automatically malicious, and the absence of a detected change does not establish that a system is uncompromised.

Results should be interpreted in context and, when necessary, correlated with additional evidence and security tools.

## Privacy and Responsible Use

Blacklight should only be used on systems for which the operator has appropriate authorization.

Collected evidence and generated reports may contain sensitive information, including machine identifiers, usernames, network addresses, configuration data, and software installation paths.

Review and appropriately protect all evidence before sharing it with third parties.

Do not submit real customer evidence, credentials, private system information, or unsanitized scan artifacts through public GitHub issues.

## Contributing

Constructive feedback, bug reports, feature suggestions, and code contributions are welcome.

When reporting an issue, include relevant information such as:

- Blacklight version.
- Windows version and build.
- Steps to reproduce the issue.
- Expected behavior.
- Actual behavior.
- Sanitized error messages or synthetic test data.

Contributions should support the project's core principles of reliability, evidence integrity, and maintainability.

## License

Copyright (c) 2026 Paul Planchon.

Blacklight is licensed under the GNU General Public License version 3 only (GPL-3.0-only).

Third-party components remain subject to their respective licenses. Applicable third-party licensing notices and corresponding source materials are provided with packaged distributions.

## Developer

Paul Planchon

TwistedSec
