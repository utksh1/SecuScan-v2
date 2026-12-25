# Docker scanner regression suite

The scanner smoke suite starts the production API image, a deliberately vulnerable Node fixture, and a temporary Node test client on a Docker network marked `internal: true`. The fixture and test client have no published host ports, and the network has no external gateway. The API is published on `127.0.0.1:${SECUSCAN_E2E_PORT:-18081}` for inspection; the test client talks to the API by its Compose service name from inside the isolated network. All three containers drop Linux capabilities and run with no-new-privileges, read-only root filesystems, bounded process/memory/CPU resources and bounded temporary filesystems.

Run from a clean checkout with Docker Engine/Compose and Node 24 available:

```bash
node scripts/e2e_docker.mjs
```

The script builds both images, waits for API health, then checks consent and role admission, malformed and metadata-service target rejection, a completed `http-headers` scan against a vulnerable fixture, persisted finding provenance, a benign security-header control, SARIF report job/download, and cancellation against the fixture's delayed route. It always removes the Compose project and its temporary database volume. On failure it prints only the last container logs after redacting the generated signing and admin secrets.

`docker/e2e/matrix.json` is the versioned smoke matrix. Pull requests and pushes to `main` run one smoke pass; the scheduled job repeats it three times to catch cleanup and nondeterminism issues. The existing broader `scripts/verify.mjs` remains the product-surface regression for non-Docker host development.

## Fixture content

The Node fixture serves benign pages, missing security headers, reflected input, fake `.env` and `.git` exposure, an admin form, a database backup sample, 404 responses and one delayed route for cancellation. All credential-looking values are inert test strings. The fixture is available only to containers on the isolated test network. `.gitleaks.toml` excludes that one intentional fixture file from repository history scanning; the separate secret-scan smoke creates a temporary dummy GitHub token outside the repository and proves the scanner catches it.

The test does not make requests to public systems or download scanner binaries. It covers the API-to-finding-to-report path with the built-in native header scanner; it is not a full accuracy benchmark for every plugin. Add scanner-specific cases to the versioned matrix and fixture before claiming broader scanner coverage.
