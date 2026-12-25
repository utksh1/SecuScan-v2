# Plugin execution security

## Threat model and current boundaries

SecuScan runs native scanners in the server/worker process and CLI plugins as child processes. The trust boundary is therefore stronger for CLI process cleanup/resource control than for hostile native code: native scanners share the worker address space and have no OS sandbox.

The runner currently applies these controls to CLI children:

- argv execution without a shell, with an emptied environment and a private per-task working directory;
- `HOME` and `TMPDIR` point at that task directory; the server user's home is not passed through;
- process-group termination on timeout/cancellation, an 8 MiB output capture cap, and a 64 KiB per-line event cap;
- Unix CPU, per-file output, core-dump and open-file limits; Linux additionally applies a data-segment memory limit;
- task-directory size monitoring every 100 ms, plus the per-file limit. The server kills the process tree when the aggregate task-directory budget is exceeded.
- On Linux, a Landlock ruleset limits filesystem access to read-only system runtime paths, the task directory (read/write), and exact operator-approved filesystem inputs. A seccomp filter denies socket creation and network syscalls unless the manifest explicitly grants a network capability. The child is started with `no_new_privs`; if the kernel cannot fully enforce the filesystem ruleset, it fails before the plugin starts.

The child environment is built from scratch. Linux receives only the fixed system `PATH`, `HOME`, `TMPDIR`, `LANG`, and the `SECUSCAN_TASK` marker; the host's `SECUSCAN_*` settings, cloud credentials, and API keys are not copied into the plugin environment. The runner has no general credential forwarding mechanism.

The versioned plugin permission declaration is `safety.permission_schema_version` plus `safety.capabilities` in each TOML manifest. Version 1 accepts only `network`, `network.connect`, `http.request`, `filesystem`, `exploit`, and `exploit.attempt`. An omitted version means v1 for existing manifests; unknown versions and unknown/duplicate capabilities fail manifest validation. Empty capability lists grant no declared capabilities. The API's denied-capability policy is checked before task creation.

On Linux, the network capability controls whether a CLI child may use sockets at all. A granted network capability is broad egress permission: target admission and connect-time checks still apply in SecuScan code, but an arbitrary third-party CLI can connect to any destination. Use an outbound proxy/firewall when a plugin needs destination-level restrictions. On non-Linux systems, capability declarations are admission checks and do not intercept arbitrary child syscalls. Native scanners are first-party code and continue to run inside the worker process; they are not an isolation boundary for untrusted native extensions.

Filesystem capability is default-deny. Operators must configure `SECUSCAN_PLUGIN_FS_ROOTS` as the platform path-list of directories that may be scanned. A filesystem CLI receives read-only access only to its resolved `target` and optional `config` paths under those roots; it cannot write under those roots. In Docker, mount approved input directories read-only and set the variable to their in-container paths. A filesystem plugin fails before launch when the variable is unset, no valid roots are configured, or an input resolves outside those roots. Linux system runtime paths such as `/usr`, the minimum `/etc` resolver/certificate files, and `/dev/null`, `/dev/zero`, `/dev/random`, and `/dev/urandom` remain available so dynamically linked tools can start; all other host paths are denied.

## Docker deployment boundary

The standard Compose API service runs as the unprivileged `secuscan` user with a read-only root filesystem, a size-bounded `/tmp` tmpfs, dropped Linux capabilities, `no-new-privileges`, and container limits for processes, memory and CPU. The test fixture below has its own equally isolated containers on a Docker network marked `internal: true`; only the API port is published to loopback.

Container limits apply to the whole API/worker container, not independently to every plugin. Docker network isolation prevents the test fixture from reaching arbitrary external hosts. The standard production Compose service still needs outbound network access for authorized scans, so it does not claim per-plugin egress isolation. For multi-tenant or untrusted third-party plugins, run workers in a separately configured container/VM with an explicit outbound proxy or firewall policy. Do not load unreviewed native plugins into a production worker.

## Resource defaults and portability

The execution host can set `SECUSCAN_PLUGIN_MAX_TIMEOUT_SECS`, `SECUSCAN_PLUGIN_MAX_MEMORY_BYTES`, `SECUSCAN_PLUGIN_MAX_FILE_BYTES`, `SECUSCAN_PLUGIN_MAX_TEMP_BYTES`, `SECUSCAN_PLUGIN_MAX_PROCESSES`, and `SECUSCAN_PLUGIN_MAX_OUTPUT_BYTES`; invalid or zero values use the defaults. Defaults are a 300-second hard timeout (or the plugin's shorter manifest timeout), 2 GiB Linux data-segment limit, 128 MiB maximum individual file, 256 MiB task-directory aggregate, 128 child processes on Linux, 128 open descriptors and 8 MiB captured output per stream. The runner records effective limits in task events. Unix limits vary by OS; Linux provides Landlock, seccomp, and the additional memory and process-count limits. Windows has direct-child cleanup and output/timeout bounds but does not have the Unix process-group or rlimit guarantees. Docker Compose adds a 256-process, 4 GiB memory, 4 CPU container ceiling and a 256 MiB no-exec `/tmp` mount.

Operators can use stricter container limits. Raising them does not add filesystem or network isolation. Observe task failure details and `/api/v1/metrics` for the existing task/event metrics; resource-limit failures are returned as failed tasks with an explicit reason.

## Plugin authoring requirements

- Request only the smallest `safety.capabilities` set needed by the tool. Do not use the generic `network` token when the narrower `network.connect` or `http.request` token describes the behavior.
- Keep commands as argv templates. Do not add shell wrappers or pass user input through shell evaluation.
- Treat all tool output as untrusted input; parsers must be bounded and must not execute extracted content.
- Use the task working directory for temporary files and stay under the manifest timeout. Never assume access to the host home directory or persistent files.
- Declare required binaries and documented non-zero exit codes. Include tests for malformed, oversized, timeout and cancellation output.

## Adversarial test coverage

`cargo test -p secuscan-exec runner::tests --locked` exercises output caps, child-tree timeout/cancellation, non-zero exit handling, task temporary storage exhaustion, and (on Linux) filesystem escape, approved-input access, and denied socket creation. `docker compose -f docker/e2e/docker-compose.yml config` validates the isolated fixture topology; the Docker E2E workflow runs authorization, malformed-target, finding persistence, report download, and cancellation paths. Host-mode execution does not claim protection from a malicious native plugin.
