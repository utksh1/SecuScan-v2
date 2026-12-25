# Plugin execution security

## Threat model and current boundaries

SecuScan runs native scanners in the server/worker process and CLI plugins as child processes. The trust boundary is therefore stronger for CLI process cleanup/resource control than for hostile native code: native scanners share the worker address space and have no OS sandbox.

The runner currently applies these controls to CLI children:

- argv execution without a shell, with an emptied environment and a private per-task working directory;
- `HOME` and `TMPDIR` point at that task directory; the server user's home is not passed through;
- process-group termination on timeout/cancellation, an 8 MiB output capture cap, and a 64 KiB per-line event cap;
- Unix CPU, per-file output, core-dump and open-file limits; Linux additionally applies a data-segment memory limit and `no_new_privs`;
- task-directory size monitoring every 100 ms, plus the per-file limit. The server kills the process tree when the aggregate task-directory budget is exceeded.

The versioned plugin permission declaration is `safety.permission_schema_version` plus `safety.capabilities` in each TOML manifest. Version 1 accepts only `network`, `network.connect`, `http.request`, `filesystem`, `exploit`, and `exploit.attempt`. An omitted version means v1 for existing manifests; unknown versions and unknown/duplicate capabilities fail manifest validation. Empty capability lists grant no declared capabilities. The API's denied-capability policy is checked before task creation.

These capability declarations are admission metadata; they do not intercept arbitrary syscalls from a child. A CLI plugin that declares network access can still open sockets directly. Native plugins also share the API/worker network namespace. Existing target admission and connect-time checks remain effective at their documented call sites, but they are not a per-plugin firewall for every third-party CLI tool.

## Docker deployment boundary

The standard Compose API service runs as the unprivileged `secuscan` user with a read-only root filesystem, a size-bounded `/tmp` tmpfs, dropped Linux capabilities, `no-new-privileges`, and container limits for processes, memory and CPU. The test fixture below has its own equally isolated containers on a Docker network marked `internal: true`; only the API port is published to loopback.

Container limits apply to the whole API/worker container, not independently to every plugin. Docker network isolation prevents the test fixture from reaching arbitrary external hosts. The standard production Compose service still needs outbound network access for authorized scans, so it does not claim per-plugin egress isolation. For multi-tenant or untrusted third-party plugins, run workers in a separately configured container/VM with an explicit outbound proxy or firewall policy. Do not load unreviewed native plugins into a production worker.

## Resource defaults and portability

The Rust child limits are compiled into the runner defaults: 300 seconds hard timeout (or the plugin's shorter manifest timeout), 2 GiB Linux data-segment limit, 128 MiB maximum individual file, 256 MiB task-directory aggregate, 128 open descriptors and 8 MiB captured output per stream. Unix limits vary by OS; Linux provides the additional memory limit and `no_new_privs`. Windows has direct-child cleanup and output/timeout bounds but does not have the Unix process-group or rlimit guarantees. Docker Compose adds a 256-process, 4 GiB memory, 4 CPU container ceiling and a 256 MiB no-exec `/tmp` mount.

Operators can use stricter container limits. Raising them does not add filesystem or network isolation. Observe task failure details and `/api/v1/metrics` for the existing task/event metrics; resource-limit failures are returned as failed tasks with an explicit reason.

## Plugin authoring requirements

- Request only the smallest `safety.capabilities` set needed by the tool. Do not use the generic `network` token when the narrower `network.connect` or `http.request` token describes the behavior.
- Keep commands as argv templates. Do not add shell wrappers or pass user input through shell evaluation.
- Treat all tool output as untrusted input; parsers must be bounded and must not execute extracted content.
- Use the task working directory for temporary files and stay under the manifest timeout. Never assume access to the host home directory or persistent files.
- Declare required binaries and documented non-zero exit codes. Include tests for malformed, oversized, timeout and cancellation output.

## Adversarial test coverage

`cargo test -p secuscan-exec runner::tests --locked` exercises output caps, child-tree timeout/cancellation, non-zero exit handling, and task temporary storage exhaustion. `docker compose -f docker/e2e/docker-compose.yml config` validates the isolated fixture topology; the Docker E2E workflow runs authorization, malformed-target, finding persistence, report download, and cancellation paths. Host-mode execution does not claim protection from a malicious native plugin or direct arbitrary socket use.
