VERSION ?= 0.4.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
IDENTITY_GENERATOR := scripts/generate_identity.py

.PHONY: agent agent-windows agent-linux identity test test-identity test-agent test-server vectors e2e e2e-emqx server-dev dev-certs docker clean winvm-up winvm-test winvm-test2 winvm-down

agent: agent-windows agent-linux

agent-windows:            ## Windows agent (amd64)
	cd agent && GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/eam-agent.exe ./cmd/eam-agent

agent-linux:              ## simulated agent for local testing
	cd agent && go build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/eam-agent-linux ./cmd/eam-agent

identity:                ## regenerate shared Go/Python identity constants
	python3 $(IDENTITY_GENERATOR)

test: test-identity test-agent test-server

test-identity:
	python3 $(IDENTITY_GENERATOR) --check

test-agent:
	cd agent && go vet ./... && GOOS=windows go vet ./... && go test ./...

test-server:
	cd server && uv run pytest -q

vectors: identity         ## regenerate both producers before verifying either fixture set
	cd agent && UPDATE_VECTORS=1 go test ./internal/protocol/ -run '^TestWriteGoVectors$$' -count=1
	cd server && UPDATE_VECTORS=1 uv run pytest -q tests/test_protocol.py -k test_write_py_vectors
	cd agent && go test ./internal/protocol/ -count=1
	cd server && uv run pytest -q tests/test_protocol.py

e2e:                      ## real server + agent + local mosquitto (needs docker)
	uv run --project server python scripts/e2e.py

e2e-emqx:                 ## private EMQX: per-device sign-in + topic ACLs via the server's hooks (needs docker)
	uv run --project server python scripts/e2e_emqx.py

dev-certs:                ## private test CA + broker cert for the local TLS broker
	uv run --project server python scripts/devtls.py deploy/tls

server-dev: dev-certs     ## run server locally against the local TLS broker (docker compose --profile local-broker)
	cd server && EAM_DATA_DIR=../data EAM_BROKER_URL=mqtts://127.0.0.1:8883 EAM_BROKER_CA=../deploy/tls/ca.crt uv run python -m eam_server serve

winvm-up:                 ## dedicated Windows 11 test VM + TLS broker (first run installs Windows)
	uv run --project server python scripts/winvm.py up

winvm-test: agent-windows ## run the agent test suite inside the Windows VM
	uv run --project server python scripts/winvm.py test

winvm-test2: agent-windows ## phase 2 in the VM: BitLocker, lock/unlock, recovery screen, offline auto-lock (~30 min)
	uv run --project server python scripts/winvm.py test2 --timeout 600

winvm-test3:              ## phase 3 in the VM: push, scripts, browser, rescue, self-update, wipes (~45 min)
	uv run --project server python scripts/winvm.py test3 --timeout 600

winvm-test4:              ## phase 4 in the VM: tamper protection, guard, update rollback, uninstall code (~25 min)
	uv run --project server python scripts/winvm.py test4 --timeout 600

winvm-test5:              ## phase 4 in the VM: signed MSI, msiexec needs the code, key rotation, publisher pinning (~15 min)
	uv run --project server python scripts/winvm.py test5 --timeout 600

dev-signcert:             ## TEST code-signing certificate (deploy/sign/); never use it for real devices
	uv run --project server python scripts/devsign.py deploy/sign

package:                  ## signed exe + MSI in dist/pkg (SIGN_PFX=... SIGN_PASS_FILE=... [SIGN_TIMESTAMP=url])
	uv run --project server python scripts/package.py --version $(VERSION) \
	  $(if $(SIGN_PFX),--pfx $(SIGN_PFX) --pass-file $(SIGN_PASS_FILE)) $(if $(SIGN_TIMESTAMP),--timestamp $(SIGN_TIMESTAMP))

winvm-down:
	uv run --project server python scripts/winvm.py down

docker:
	docker compose build

clean:
	rm -rf dist
