---
name: sbom-maker
description: Generate a CycloneDX software bill of materials from npm lockfiles with license-risk analysis.
runx:
  category: security
  tags:
    - sbom
    - cyclonedx
    - spdx
    - license
    - dependencies
    - supply-chain
---

## What this skill does

This skill generates a CycloneDX-compatible Software Bill of Materials (SBOM)
from a Node.js project's committed `package-lock.json`. It extracts exact
installed package versions, resolves package metadata inline (no network calls),
and produces a machine-readable SBOM with license classification and risk
findings.

The skill is read-only. It does not install dependencies, execute target code,
modify repositories, query external registries, or open issues. All component
resolution is performed from the lockfile itself — the `resolved` URL and
`integrity` hash are used as-is without network lookups.

## When to use this skill

Use this skill when an agent or operator needs a reproducible SBOM snapshot for
a public or internal Node.js project. It is appropriate before:

- Security reviews or compliance audits
- Supply-chain risk assessments
- License compliance checks
- Release readiness verification
- Incident response dependency inventory

The output follows the CycloneDX JSON schema (bom-1.6) for interoperability
with standard tooling.

## When not to use this skill

Do not use this skill for private lockfiles unless the contents are approved
for external processing. Do not use it as a vulnerability scanner, package
installer, or automated remediation tool.

Do not use the output as proof that a project has no license conflicts.
Resolution is derived from lockfile metadata and may not reflect actual
package contents.

## Procedure

1. Read `package_lock_path` or `package_lock_url`.
2. Record byte length and SHA-256 for the lockfile input.
3. Extract all pinned components from the lockfile.
4. Classify each component's license from `package.license` or `package.licenses`.
5. Compute license-risk flags based on SPDX license identifiers.
6. Emit `sbom.cyclonedx.result.v1` with components, license summary, and risk findings.
7. Write `evidence.json`, `report.md`, and `bom.json` when `output_dir` is provided.

## License risk classification

| Risk level | Condition |
|---|---|
| **high** | Copyleft licenses: GPL-2.0, GPL-3.0, AGPL-3.0, SSPL-1.0, EUPL-1.2, OSL-3.0 |
| **medium** | Weak copyleft: LGPL-2.1, LGPL-3.0, MPL-2.0, EPL-1.0, EPL-2.0, CPL-1.0 |
| **low** | Permissive: MIT, ISC, BSD-2-Clause, BSD-3-Clause, Apache-2.0, 0BSD, Unlicense, CC0-1.0 |
| **unknown** | License not detected or non-standard identifier |

## Edge cases and stop conditions

Return `needs_input` when neither `package_lock_path` nor `package_lock_url` is
provided. Return `refused` when the caller asks the skill to install packages,
execute target code, query external registries, or mutate the target repository.

Stop with an error when the lockfile cannot be read, when the URL is not HTTPS,
when the lockfile is not valid JSON, or when it does not contain a `packages`
object.

For local paths and output paths, the resolved path must stay inside the skill
directory.

## Output schema

The primary output is `sbom_cyclonedx_result`, with schema
`sbom.cyclonedx.result.v1`:

```json
{
  "schema": "sbom.cyclonedx.result.v1",
  "data": {
    "target": {
      "name": "string | null",
      "repo": "string | null",
      "ref": "string | null"
    },
    "source": {
      "kind": "file | url",
      "ref": "string",
      "bytes": 0,
      "sha256": "hex"
    },
    "scanner": {
      "name": "sbom-maker",
      "version": "0.1.0",
      "format": "CycloneDX 1.6"
    },
    "policy": {
      "ecosystem": "npm",
      "scan_scope": "direct | all",
      "include_dev": false,
      "target_code_executed": false,
      "target_packages_installed": false,
      "network_calls": 0
    },
    "summary": {
      "total_components": 0,
      "licensed_components": 0,
      "unlicensed_components": 0,
      "high_risk_licenses": 0,
      "medium_risk_licenses": 0,
      "low_risk_licenses": 0,
      "unknown_licenses": 0
    },
    "components": [],
    "license_summary": {},
    "risk_findings": [],
    "validation": {
      "valid": true,
      "every_component_has_version": true,
      "every_component_has_name": true
    }
  }
}
```

## Inputs

- `target_name`: human-readable project name.
- `target_repo`: source repository URL.
- `target_ref`: immutable commit or release reference.
- `package_lock_path`: local path to a `package-lock.json`.
- `package_lock_url`: public URL for a `package-lock.json`.
- `scan_scope`: `direct` or `all`; defaults to `direct`.
- `include_dev`: include dev dependencies when true; defaults to false.
- `output_dir`: optional directory for `evidence.json`, `report.md`, and `bom.json`.

## Outputs

- `sbom_cyclonedx_result`: complete packet.
- `evidence_json`: same evidence as machine-checkable JSON.
- `report_md`: concise report with component list and license risk summary.
- `bom_json`: CycloneDX-compatible SBOM document.
