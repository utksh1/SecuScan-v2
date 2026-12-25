# Local Greenbone / GVM setup

Greenbone Vulnerability Management (GVM), including the OpenVAS scanner, can be
run locally for development and authorized fixture scans. The helper script
uses Greenbone's official Community Edition Compose file and container images.
Greenbone describes this Community Container setup as an evaluation and learning
setup, not a production deployment.

## Requirements

- Docker Desktop, OrbStack, or Docker Engine with the Compose v2 plugin.
- Recommended: 4 CPU cores, 8 GB RAM, and 60 GB free disk. Minimum: 2 CPU
  cores, 4 GB RAM, and 20 GB free disk.
- Internet access to download container images and Greenbone feed data.

The first pull and feed import can take hours. Do not run a scan until the feed
data and scan configurations have finished loading.

## Install and start

From the SecuScan repository root:

```sh
scripts/gvm.sh setup
```

The script stores Greenbone's Compose file and its state under
`~/greenbone-community-edition`. Override that location with
`SECUSCAN_GVM_DIR=/path/to/folder` if needed; keep the override outside the
SecuScan repository because it also holds the generated admin password. The Compose defaults keep the web
interface bound to localhost. On first setup the script creates a random admin
password and stores it in `admin-password.txt` with mode `0600`. Open
<https://127.0.0.1> after feed import and scan configurations finish loading,
then sign in as `admin` using that file. Keep the file local and private.

If you start Greenbone manually without the helper, its initial credentials are
`admin` / `admin`. Change the password immediately:

```sh
docker compose -f "$HOME/greenbone-community-edition/compose.yaml" \
  exec -u gvmd gvmd gvmd --user=admin --new-password='choose-a-strong-password'
```

The GSA browser may warn about its self-signed certificate on a local install.
Do not make the management interface publicly reachable to work around that.

## Day-to-day commands

```sh
scripts/gvm.sh status  # list Greenbone services
scripts/gvm.sh logs    # follow logs; press Ctrl-C to stop following
scripts/gvm.sh stop    # stop containers and preserve feed/database volumes
scripts/gvm.sh start   # resume the existing install
scripts/gvm.sh update  # refresh Greenbone's compose file/images and restart
```

`stop` preserves data. Removing the stack with `docker compose down -v` deletes
the feed and database volumes, so use that only when intentionally resetting
the installation.

## Make a safe fixture target

Only scan systems you own or have explicit permission to assess. Prefer a
deliberately vulnerable VM/container on a private lab network, not a public host
or your everyday workstation. A scan target must be reachable from inside the
Greenbone scanner containers; `127.0.0.1` there refers to the scanner container,
not the Mac or Linux host. Record the fixture image/version and target address
alongside scan results so the acceptance run can be reproduced.

Before scanning, wait until the Greenbone logs show that the scan config (for
example, “Full and fast”) has been imported. Create a target for the fixture in
GSA, create a task using the intended configuration, and run only against that
fixture. For SecuScan's OpenVAS acceptance, the fixture must also provide a
controlled authenticated-vulnerability case and credentials that are safe to
use in the lab.

## SecuScan integration details

SecuScan's OpenVAS integration is still under development. Local GVM setup alone
does not complete issue #35. Once the integration is ready, the test needs the
reachable GVM connection method and details (GMP over a local Unix socket, SSH,
or TLS), a dedicated GVM account, the fixture address, scan config, and any
fixture-only credentials. Do not commit passwords, API secrets, or private
certificates to the repository; provide credentials through a local ignored
configuration or secret store.

Greenbone's official references:

- [Community Container setup](https://greenbone.github.io/docs/latest/22.4/container/)
- [Feed loading and scan configuration](https://greenbone.github.io/docs/latest/22.4/container/workflows.html)
- [GMP/OSP connection types](https://greenbone.github.io/gvm-tools/connectiontypes.html)
