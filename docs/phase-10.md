# Phase 10 · Local assessment report review

The authenticated CIS Assessments page now includes a browser-only viewer for a restricted subset of [NIST XCCDF 1.2](https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/xccdf). The [NIST specification](https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7275r4.pdf) describes the TestResult and rule-result fields. The viewer projects selected fields without schema validation, engine execution, external reference resolution or benchmark content.

## Local review

1. Build the frontend as described in the README. Sign in on localhost as a non-emergency Admin, Analyst or Auditor. Open **CIS Assessments** and expand **Review local XCCDF reports**.
2. Use a sanitized, authorized UTF-8 XML fixture. Select **Baseline XML**. Review the reported target, benchmark, version, profile, tool, time and SHA-256 of the original file. An absent field remains unverified.
3. Select **Follow-up XML**. Benchmark ID, version, profile ID and target must all be present and equal. A filename or reference URL cannot establish benchmark identity. Confirm target identity, applicability, time order and report authenticity independently.
4. Review changes and unresolved outcomes. A missing rule does not prove remediation. Repeated rule IDs are ambiguous, overrides require review and unchecked or unrecognized outcomes stay visible. Use an independent checklist to find rules absent from both reports. A passing row represents the reported outcome only.
5. **Download local review** exports unsigned JSON with all projected rule rows, source digests and comparison data regardless of the active filter. It excludes the original XML. Keep originals securely for provenance. Use **Clear local files** to remove the current selection and result from the view. This does not remove downloaded files.

## Expected rules and manual evidence

This increment adds an optional browser-only checklist. It uses the same frontend setup as report review. No server migration or new service is required.

1. With the intended reports selected, choose **Download blank checklist**. Complete metadata is required. The template contains the exact report digests, benchmark, version, profile and target. Keep this metadata private.
2. Populate the empty rules array from an authorized, independently reviewed profile. Deriving all expected rules from scanner output would miss omissions. Use distinct rule IDs. Example entries for a synthetic exercise follow.

    ```json
    [
      {"id":"example-one","kind":"automated"},
      {"id":"example-two","kind":"manual"}
    ]
    ```

3. For each manual rule, optionally set its baseline and followUp properties to the expected lowercase SHA-256 digests of the respective evidence files. Use a trusted evidence register. Omit followUp when there is no follow-up report. A missing digest keeps the item unresolved.
4. Select the completed file under **Checklist JSON**. Use UTF-8 JSON up to 1 MiB with 1–10,000 rules. An invalid checklist blocks export until corrected or cleared. Missing, duplicate and conflicting report metadata must be investigated separately.
5. Select all supporting files together under **Evidence files**. The browser hashes up to 100 nonempty files totaling 32 MiB. Replacing the selection discards earlier matches. A matching digest does not prove the evidence is authentic, current, applicable or sufficient. Manual rules always require review, even when the XML reports pass.
6. Inspect the missing count and review items for each report. **Show all expected rules** includes automated passes. The separate XML table still contains unlisted observations. The exported coverage section includes report and checklist digests, rule IDs, expected digests and match states. It omits evidence filenames and contents. The checklist and export are unsigned and cannot authorize any action.
7. Changing either XML file resets checklist results. **Clear checklist** removes only the checklist and evidence selection. Downloaded files remain on disk.

## Security and boundaries

The viewer supports a standalone TestResult or a Benchmark with one direct TestResult in the XCCDF 1.2 namespace. A [NIST ARF](https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/arf) 1.1 asset-report-collection may contain exactly one such result under reports/report/content. The digest covers the entire input file. Multi-result selection is unsupported. Use **Download assessment summary** for an unsigned text projection of all recorded rules and expected items requiring review. A single target is required. Input is bounded to 8 MiB and 10,000 rule results per file. The viewer rejects document type declarations, custom entities, processing instructions and nested elements in scalar result fields. React displays projected strings as text. No raw report upload, persistence, external lookup or authorization is added. Local results never feed approvals, signed exercises, inventory, readiness or a production control score. Treat downloaded target metadata as sensitive.

Use synthetic fixtures for development. Native product samples, signed XML verification, multi-result ARF bundles, licensed profile coverage and manual evidence adjudication remain outstanding. Local review cannot establish whether two reports refer to the same immutable image. This increment does not run CIS-CAT or OpenSCAP.

## Validation and rollback

Run npm run build in frontend, then run python tests/browser_smoke.py and PYTHONPATH=. python tests/browser_identity.py from the root in the test virtual environment with Chromium installed. The report checks use in-memory synthetic XML. For rollback of the checklist only, rebuild the viewer at 00ba230. For rollback of the entire viewer, rebuild the prior frontend at ef003b3 in a separate checkout. No schema migration or inventory change is required.
