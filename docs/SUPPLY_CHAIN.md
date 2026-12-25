# Supply-chain checks

## Inventory and CI

- Rust crates are declared in the workspace manifests and pinned by the root `Cargo.lock`.
- Frontend dependencies are declared in `frontend/package.json` and pinned by `frontend/package-lock.json`.
- The deployable server image is built from `docker/Dockerfile`; OS packages are installed from the Debian Bookworm repositories at image-build time.
- Scanner command-line tools are optional host/container dependencies described by plugin manifests. They are not installed in the default runtime image, so the image SBOM does not inventory tools installed separately by an operator.

`.github/workflows/supply-chain.yml` runs `cargo-audit 0.23.0` against the Cargo lockfile, `npm audit` against the npm lockfile, and Gitleaks `8.30.1` over the full Git history and checkout. On release publication, it builds the release-tag container image and uploads an SPDX JSON SBOM as a workflow artifact and release asset.

Local commands:

```bash
cargo install cargo-audit --version 0.23.0 --locked
cargo audit --file Cargo.lock
(cd frontend && npm audit --audit-level=high)
docker run --rm -v "$PWD:/scan:ro" ghcr.io/gitleaks/gitleaks:v8.30.1 \
  detect --source /scan --config /scan/.gitleaks.toml --redact --no-banner
```

To verify the SBOM workflow without publishing a release, dispatch it from a release tag and download its artifact:

```bash
gh workflow run supply-chain.yml --ref vX.Y.Z
gh run list --workflow supply-chain.yml --limit 1
artifact="secuscan-$(git rev-parse vX.Y.Z).spdx.json"
gh run download RUN_ID --name "$artifact"
jq -e '.spdxVersion and .packages and (.packages | length > 0)' "$artifact/$artifact"
```

Publishing a GitHub release triggers the same image build and adds the SPDX JSON SBOM as a release asset. Download and validate it with `gh release download vX.Y.Z --pattern 'secuscan-*.spdx.json'` followed by the same `jq` check. A manual dispatch produces a workflow artifact for inspection; it does not publish a release asset.

The CI workflow also runs two temporary, disposable checks: `fixtures/supply-chain/vulnerable-npm/package.json` must be rejected by npm audit, and a generated dummy GitHub token must be detected by Gitleaks. The dummy token is created under the runner's temporary directory, redacted by Gitleaks, and removed by a shell trap. It is not committed or printed.

## Triage and exceptions

1. Confirm the advisory applies to the locked version and the enabled feature/API path. Record whether the vulnerable code is reachable in a shipped binary or container.
2. Prefer updating the affected dependency and lockfile. Re-run both the audit and the relevant tests.
3. If no safe update is available, create a follow-up issue and add an exception record with the advisory ID, package/version, owner, reachability rationale, compensating control, and an expiry date no more than 30 days away.
4. Reassess the exception before expiry. Remove it as soon as a fixed version is available. Do not suppress an advisory only to make CI green. Every active exception must link to a distinct follow-up issue.
5. Treat critical and high severity advisories as release blockers unless the documented exception is approved by the project security owner. Moderate findings require a reachability and upgrade review; low findings are recorded and revisited during dependency updates.

The current temporary entries in `.cargo/audit.toml` cover `lopdf` 0.26.0 and `zip` 8.6.0 only. `lopdf` is used by `genpdf` to construct PDFs from SecuScan's rendered report objects; this service does not parse uploaded PDFs. `zip` is pinned by `docx-rs`, which SecuScan uses only to write DOCX reports; no untrusted archive is extracted. SecuScan maintainers own the review and approved the temporary reachability exception. It expires on 2027-01-24 UTC and is tracked by follow-up issue #54. Replace or patch these report dependencies before expiry. These reachability limits do not apply if future features parse user supplied PDFs or archives.

Exception record template:

```text
Advisory ID / package / locked version:
Owner:
Follow-up issue:
Reachability and impact rationale:
Compensating control:
Approved by:
Expiry (UTC, <= 30 days):
```

If Gitleaks finds a real credential, revoke or rotate it immediately, remove it from active configuration, and assess Git-history exposure. Removing a credential from the latest tree does not make a leaked credential safe. Never paste unredacted scanner output into an issue or log.

## Limits

- RustSec and npm advisory databases change over time, so the same lockfile can produce different audit results on different days. CI uses the lockfiles as inputs and does not update dependencies automatically.
- The Gitleaks action scans the repository history available to the checkout; the workflow fetches full history. Its built-in rules can miss novel secret formats and can flag examples, so findings need review.
- The SPDX artifact inventories the built image. It does not cover scanner tools installed later outside that image, deployment-time secrets, or runtime-loaded plugin data.
- Action references are version tags. Review upstream release notes before updating them, and consider pinning audited commit SHAs for deployments with stricter action provenance requirements.
