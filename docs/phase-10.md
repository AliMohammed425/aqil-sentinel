# Phase 10 · Local assessment report review

The authenticated CIS Assessments page now includes a browser-only viewer for a restricted subset of [NIST XCCDF 1.2](https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/xccdf). The [NIST specification](https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7275r4.pdf) describes the TestResult and rule-result fields. The viewer projects selected fields without schema validation, engine execution, external reference resolution or benchmark content.

## Local review

1. Build the frontend as described in the README. Sign in on localhost as a non-emergency Admin, Analyst or Auditor. Open **CIS Assessments** and expand **Review local XCCDF reports**.
2. Use a sanitized, authorized UTF-8 XML fixture. Select **Baseline XML**. Review the reported target, benchmark, version, profile, tool, time and SHA-256 of the original file. An absent field remains unverified.
3. Select **Follow-up XML**. Benchmark ID, version, profile ID and target must all be present and equal. A filename or reference URL cannot establish benchmark identity. Confirm target identity, applicability, time order and report authenticity independently.
4. Review changes and unresolved outcomes. A missing rule does not prove remediation. Repeated rule IDs are ambiguous, overrides require review and unchecked or unrecognized outcomes stay visible. A rule absent from both reports cannot be detected. A passing row represents the reported outcome only.
5. **Download local review** exports unsigned JSON with all projected rule rows, source digests and comparison data regardless of the active filter. It excludes the original XML. Keep originals securely for provenance. Use **Clear local files** to remove the current selection and result from the view. This does not remove downloaded files.

## Security and boundaries

Only a standalone TestResult or a Benchmark with one direct TestResult in the XCCDF 1.2 namespace is supported. A single target is required. Input is bounded to 8 MiB and 10,000 rule results per file. The viewer rejects document type declarations, custom entities, processing instructions and nested elements in scalar result fields. React displays projected strings as text. No raw report upload, persistence, external lookup or authorization is added. Local results never feed approvals, signed exercises, inventory, readiness or a production control score. Treat downloaded target metadata as sensitive.

Use synthetic fixtures for development. Native product samples, signed XML verification, ARF bundles, licensed profile coverage and manual evidence adjudication remain outstanding. Local review cannot establish whether two reports refer to the same immutable image. This increment does not run CIS-CAT or OpenSCAP.

## Validation and rollback

Run npm run build in frontend, then run python tests/browser_smoke.py and PYTHONPATH=. python tests/browser_identity.py from the root in the test virtual environment with Chromium installed. The report checks use in-memory synthetic XML. For rollback, rebuild the prior frontend at ef003b3 in a separate checkout. No schema migration or inventory change is required.
