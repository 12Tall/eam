# Continuous integration

The GitHub Actions workflow is `.github/workflows/ci.yml`. It runs for pushes to
`master`, pull requests, and manual dispatch. A superseded run for the same ref is
cancelled automatically.

## Checks

The initial workflow uses one GitHub-hosted Ubuntu job and runs, in order:

1. Install Go from `agent/go.mod` and Python from `server/.python-version`.
2. Read the pinned uv version from `server/Dockerfile`, install it, and install
   Python development dependencies with `uv sync --locked`.
3. Check Go formatting without rewriting files.
4. Require both committed cross-language protocol fixture files. The Go and
   Python test suites validate these fixtures; CI does not regenerate them.
5. Run `make test`: verify generated shared identity constants and identity vectors,
   run Go static checks for Linux and Windows, Go unit tests, and Python server tests.
6. Run the existing `make agent-windows` target to cross-compile the Windows agent.
7. Check that dependency files and protocol fixtures were not changed by tests.
8. Validate Docker Compose with `.env.example` and all profiles enabled. This only
   resolves and validates configuration; it does not start containers.
9. Build the server Docker image without running or publishing it.

Shared product, protocol, service, and VM names are defined in `shared/identity.json`.
`make identity` generates the committed Go/Python constants and shared identity
vectors. `make test` rejects stale generated files. `make vectors` regenerates
both language-specific fixture sets before checking either one.

Runtime requirements remain in the project files above instead of being copied
into the workflow. The test and Windows build commands reuse the Makefile.
`server/.dockerignore` limits the image build context to its required inputs.

## Safety boundaries

- The workflow token has only `contents: read`; checkout does not persist it.
- Third-party Actions are pinned to full commit IDs. Review their changes before
  updating those pins.
- No repository secrets, production credentials, or self-hosted runners are needed.
- `EAM_FILEKIWI_LIVE=0` disables the opt-in external upload test.
- `UPDATE_VECTORS=0` keeps fixture generation disabled. Its pytest skip is expected.
- No real endpoints, Windows VMs, device-management operations, releases, signing,
  deployments, image pushes, or artifact uploads are performed.
- The build is an unsigned compile check, not a signed MSI release.
- A successful workflow is not Windows hardware acceptance or a complete security
  audit. Compose validation uses example values; it does not verify real deployment
  credentials, network reachability, mounted files, or service health.

## Reviewing results

Use the Actions tab of `12Tall/eam`. Inspect the run for the exact commit and event;
a workflow file on disk is not evidence of a passing remote run. Pull-request
checks may run against GitHub's synthetic merge commit.

For a local preflight, inspect the workflow and run `git diff --check`. Validate
Compose without starting services:

```sh
docker compose --env-file .env.example --profile '*' config --quiet
```

The normal project tests are available through `make test`. Docker image build verification
requires access to a Docker daemon. Do not bypass local Docker permissions or
register a self-hosted runner to work around a failed check.

Existing Windows VM and broker integration procedures remain separate and must
only run with explicit authorization in their isolated test environments.
