# How to Use Blacklight

## Getting Started

Extract the entire Windows release archive before running Blacklight.exe.
Keep the executable and its accompanying runtime files together.

Run with administrative privileges when authorized to collect information
that requires elevation. Review collection errors and completion status
before interpreting results.

## Organizing Your Evidence

Choose a dedicated evidence storage root. Blacklight organizes evidence
by business, organization, or user, and then by machine.

Example:

    Example Evidence/
        Example Business/
            Office 01/
                machine-history.json
                baseline/
                    scan.json
                    baseline-record.json
                comparison_<timestamp>/
                scan_<timestamp>/
            Office 02/
                baseline/
        Another Business/
            Reception/
                baseline/

When saving evidence:

1. Select the common evidence storage root.
2. Select an existing organization from the editable owner dropdown,
   or enter a new organization.
3. Blacklight suggests the organization entered in the report context,
   when available.
4. Blacklight resolves the machine workspace and saves the evidence.

Do not select an organization, workstation, baseline, or saved scan
directory as the storage root.

## Evidence Scan

1. Click Evidence Scan and enter the requested report context.
2. Allow collection to finish.
3. Review collection status, errors, and observations.
4. Click Save Evidence and select the storage root and owner.
5. Generate a PDF report if required.

An Evidence Scan does not require an existing baseline.

## Establishing a Baseline

1. Click Baseline Scan.
2. Enter the organization, device label, and technician information.
3. Allow collection to finish and review the results.
4. Click Save Baseline.
5. Select the common evidence storage root.
6. Confirm or enter the organization in the dropdown.

Blacklight creates or reuses the machine workspace and saves the
baseline within it.

If replacing a baseline, review the confirmation carefully and use
the controlled replacement workflow. Do not manually overwrite
original evidence.

A baseline represents the observed system state. It does not prove
that the system is clean or trustworthy.

## Scanning Against a Baseline

1. Click Scan Against Baseline.
2. Navigate to the saved machine's baseline directory containing
   scan.json and baseline-record.json.
3. Confirm that the correct baseline has loaded.
4. Click Start Scan and enter the current report context.
5. Wait for the comparison to finish.
6. Review changes and document observations requiring investigation.
7. Click Save Comparison.
8. Select the common evidence storage root, NOT the baseline directory.
9. Select the established organization from the dropdown.

The comparison is saved alongside the baseline in the machine workspace.
Generate a PDF report if required.

## Comparing Saved Scans

1. Click Compare Saved Scans.
2. Select the saved baseline directory.
3. Select the follow-up scan or saved comparison directory containing
   scan.json.
4. Review the comparison and confirm the intended scan date order.
5. Save the comparison using the common storage root and owner.

This workflow does not perform new live collection.

## Opening Existing Evidence

Use Open Existing Scan to select a saved JSON scan artifact for review.

Integrity statuses:

- Verified: stored and calculated evidence hashes match.
- Mismatch: the hashes differ.
- Unverified: no stored hash is available.

A verified hash does not independently authenticate evidence origin
or replace chain-of-custody procedures.

## Reporting and Evidence Handling

Use Blacklight's PDF export controls to document observations and
comparison findings. Review reports before distribution.

JSON evidence and PDF reports may contain sensitive system information.
Preserve original evidence and restrict access appropriately.

A lack of flagged changes is not proof of system security.
