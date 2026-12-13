# EAM — Windows endpoint management over MQTT

A background agent for Windows PCs (Go) and a management server with a web console (Python). They
talk over MQTT, so the server can sit **behind NAT** and use a **public broker**. Every message is
signed and end-to-end encrypted on top of TLS, devices are addressed by rotating anonymous tags
(the broker never sees who is who), and the server database is encrypted at rest (SQLCipher).

| | |
|---|---|
| **Agent** | `agent/` — Go, single `eam-agent.exe`, runs as a SYSTEM service |
| **Server** | `server/` — FastAPI + Jinja2/htmx, SQLite, Docker |
| **Protocol** | v2: Ed25519 + NaCl box, padded frames, rotating per-device topic tags, anonymous enrollment — `docs/PROTOCOL.md` |
| **Design** | architecture, threat model, lock/wipe mechanics — `docs/DESIGN.md` |
| **Plan** | phases and status — `docs/ROADMAP.md` |
| **CI** | GitHub Actions checks and validation boundaries — `docs/CI.md` |
| **Runbook** | lost-device helpdesk steps + deploy checklist (EN/中文) — `docs/RUNBOOK.md` |

> **Pre-deployment identity reset:** the current code uses EAM product, service and protocol
> names. Shared names are maintained in `shared/identity.json` (`make identity`);
> regenerate protocol fixtures with `make vectors`. This is not an upgrade path for
> older clients or encrypted data. The historical Windows VM results below predate
> this rename; the renamed service and MSI still require fresh Windows acceptance.

**Status: Phase 4 (v0.4)** — enrollment with admin approval, full inventory, BitLocker
recovery-key escrow, roles, EN/中文 UI; **lock / unlock / BitLocker management** (enable with escrow
first, rotate, OS lock, BitLocker recovery lock, power, messages, lost mode, offline auto-lock); and
**data & erase**: remote file browser, file rescue (AES-256 password ZIP to file.kiwi or to this
server), file push, PowerShell/cmd scripts, agent self-update, crypto-erase, MDM factory reset and
selective delete — every action with dry-run; and **production hardening**: tamper protection (locked
service, guard service, update rollback, per-device uninstall code, tamper alerts), signed MSI built on
Linux, publisher pinning for updates, server key rotation, encrypted backups, an optional private EMQX
broker with per-device sign-in and topic ACLs, and Windows Location. Phases 2–4 are verified end to
end in a Windows 11 VM with a virtual TPM (`make winvm-test2` … `winvm-test5`).

## Quick start (local, no Windows needed)

```bash
make test        # Go + Python unit tests, Windows cross-vet, cross-language vectors
make e2e         # real server + real agent (simulated Windows) + TLS Mosquitto; checks nothing leaks on the wire
make e2e-emqx    # same idea against a private EMQX with per-device sign-in and topic ACLs
```

Manual run (TLS broker with a private test CA):

```bash
make dev-certs   # deploy/tls/{ca.crt,broker.crt,broker.key}
docker run -d --name mosq -p 127.0.0.1:8883:8883 -v $PWD/deploy/tls:/tls:ro \
  -v $PWD/deploy/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro eclipse-mosquitto:2
cd server
export EAM_DATA_DIR=../data EAM_BROKER_URL=mqtts://127.0.0.1:8883 EAM_BROKER_CA=../deploy/tls/ca.crt
uv run python -m eam_server create-user admin --role admin
uv run python -m eam_server create-token --label dev --out ../dev-agent.json   # embeds the CA for the agent
uv run python -m eam_server serve            # http://127.0.0.1:8080
# other terminal:
make agent-linux && ./dist/eam-agent-linux run --config dev-agent.json --data-dir ./eam-data
# approve the device under "Enrollments"
```

## Deploy the server (office server, Docker)

New installations need an empty data directory. Existing stores are **not silently upgraded on startup**.
Before updating an existing store, follow the [offline schema upgrade procedure](docs/RUNBOOK.md#database-schema-upgrades-offline).
Preserve the original database, keys and backups; unknown/older partial schemas require review rather than automatic repair.

```bash
cp .env.example .env        # set EAM_ADMIN_PASSWORD, EAM_LAN_BIND=<server LAN IP>, TZ
mkdir -p data && docker compose up -d --build
```

- The admin UI listens on `EAM_LAN_BIND:8080`. **Do not port-forward it.**
- The file endpoint listens on `:8443` (HTTPS, self-signed, pinned by the agents). Forward a static
  public port on the router to it, then open **Settings → Public file endpoint**: the server shows
  the detected public IP and warns about CGNAT / double NAT; enter the public port (and a DDNS name
  if you have one). Without it, rescue to file.kiwi still works; push, agent update and rescue to
  the server need it.
- **Back up the data directory** (keys, KEK, database, files) — encrypted with a passphrase:
  `docker compose exec eam-server python -m eam_server backup --out /data/backup-$(date +%F).eamb`, then copy
  it off the server. Restore: `python -m eam_server restore --in FILE` into an empty data directory. Agents
  trust only this server's keys; the KEK decrypts the escrowed BitLocker recovery keys.
- Server key rotation: Settings → Server identity → Rotate (devices switch at their next hello).
- Alerts (optional): Settings → Alerts generates a unique secret channel id and pushes high-signal
  events (lost device online, tamper, offline self-lock, agent removed, wipe done) to it; subscribe in
  the ntfy app, a browser, or your own ntfy instance. Off by default; alerts never carry recovery keys.
- Rootless Docker: set `EAM_UID=0` / `EAM_GID=0` in `.env`.

## Install the agent (Windows 10/11, elevated prompt)

1. Console → **Enrollment tokens** → create → download `eam-agent.json` (shown once). Keep
   *Tamper protection* ticked.
2. Build the signed package on Linux: `make package VERSION=0.4.0 SIGN_PFX=codesign.pfx SIGN_PASS_FILE=pass.txt
   SIGN_TIMESTAMP=http://timestamp.digicert.com` → `dist/pkg/eam-agent.exe` + `eam-agent-0.4.0.msi`
   (without `SIGN_PFX` unsigned; `make dev-signcert` makes a *test* certificate).
3. On the PC: `msiexec /i eam-agent-0.4.0.msi CONFIG=C:\full\path\eam-agent.json /qn`
   (or `eam-agent.exe install --config eam-agent.json`). Deploy with GPO/Intune/RMM as you like.
4. Console → **Enrollments** → Approve.

The agent runs silently as a SYSTEM service (session 0: no window, tray icon or console; all child
processes are spawned with no window), so the logged-in user does not see it — but it is Authenticode-
signed and keeps its real service name, not hidden from administrators or anti-virus.
`eam-agent.exe status` shows device id and enrollment state; logs are in `C:\ProgramData\EAM\agent.log`.
Removal needs the device's **uninstall code** (device page → Overview → Uninstall code, audited):
`eam-agent.exe uninstall --code XXXX-XXXX-XXXX-XXXX` or `msiexec /x eam-agent-0.4.0.msi UNINSTALLCODE=XXXX-…`.
Agent updates: Settings → Agent builds → upload → *Deploy to all* (a signed agent only accepts builds signed
by the same publisher; a build that does not stay running is rolled back by the guard).

## Private broker (optional, recommended for production)

```bash
make dev-certs                                   # or your own certificate in deploy/tls/broker.{crt,key}
python3 scripts/emqx_conf.py --hook-url http://eam-server:8080 --secret-file data/broker-hook.secret
# .env: EAM_BROKER_URL=mqtts://emqx:8883  EAM_BROKER_USERNAME=eam-server  EAM_BROKER_PASSWORD=<random>
#       EAM_BROKER_HOOK_SECRET=<contents of data/broker-hook.secret>  EAM_AGENT_BROKER_AUTH=eam-hmac
#       EAM_AGENT_BROKER_URL=mqtts://<public name>:8883   (+ EAM_AGENT_BROKER_CA for a private CA)
docker compose --profile private-broker up -d    # forward 8883 on the router
```

Agents created from new tokens sign in with credentials derived from their keys; the broker asks the
server for every sign-in and topic (`make e2e-emqx` tests it against real EMQX).

### Automated test in a real Windows VM

```bash
make winvm-up     # dedicated Windows 11 LTSC VM (dockur, QEMU/KVM) + TLS broker; first run installs Windows
make winvm-test   # installs eam-agent.exe as a service in the VM and runs the checks
make winvm-test2  # phase 2: BitLocker, lock/unlock, recovery screen + escrowed key, offline auto-lock (~25 min)
make winvm-test3  # phase 3: push, scripts, browser, rescue (7-Zip checked), self-update, wipes (~45 min)
make winvm-test4  # phase 4: admin cannot stop/remove the agent, guard repairs, update rollback, uninstall code
make winvm-test5  # phase 4: signed MSI, msiexec needs the code, key rotation, publisher pinning
make winvm-down   # stop (disk kept in .vm/)
```

Web console of the VM: http://127.0.0.1:18007. Reports: `.vm/shared/results/<run>/report.json`.

### Testing in a Windows container
Tick **Dry-run only** when creating the token. Expect inventory to work, while BitLocker, TPM and
MDM wipe show as unavailable — containers have none of them. Run the agent in the foreground with
`eam-agent.exe run --config eam-agent.json --data-dir C:\eam` if the container has no service manager.
Lock/wipe (phase 2+) **must** be validated on a Windows 11 VM with a virtual TPM before real use.

## Repository layout

```
agent/        Go agent  (cmd/eam-agent, internal/{protocol,agent,platform,state,service,config,logx,rescue,transfer})
server/       Python server (eam_server/{protocol,services,mqtt_worker,web,auth,models,...}, tests/)
testdata/     cross-language crypto vectors
scripts/      e2e.py (end-to-end), winvm*.py (Windows VM tests), devtls.py, ece_crosscheck.mjs
deploy/       dev broker config
docs/         DESIGN, PROTOCOL, ROADMAP
```

## License

EAM is licensed under the [MIT License](LICENSE). Third-party components
retain their own licenses; see [Third-party notices](THIRD-PARTY-NOTICES.md).

## Security notes (prototype)
- The SQLCipher database key and the recovery-key encryption both derive from `data/kek.key`.
  Encryption at rest only protects copies/backups of `eam.db` if the KEK lives elsewhere — set
  `EAM_KEK` from a secret store and delete `kek.key` for production.
- The public broker sees topic names and traffic timing, and anyone can flood it — content stays
  confidential and unforgeable. Use a private EMQX with per-device auth for production.
- No 2FA by design decision; keep the UI on the LAN and review the audit log.
- An unsigned agent that manages BitLocker will likely be flagged by Defender: buy an OV/EV code-signing
  certificate and use `make package SIGN_PFX=…`. Once deployed signed, agents refuse unsigned updates.
- Tamper protection stops casual removal and reports attempts; an administrator who takes ownership (or
  runs code as SYSTEM) can still remove the agent. BitLocker + recovery lock is what protects lost data.
- Rescued archives use WinZip AES-256: open them with 7-Zip (Windows Explorer cannot). file.kiwi
  keeps them free to download for ~24 h; the console shows a countdown. The ZIP password and the
  file.kiwi link (its `#key` fragment) only travel inside the encrypted channel and are revealed to
  admins with an audit entry.
- `wipe.crypto` destroys the escrowed recovery keys of the erased volumes on the server too: there is
  no way back. Rescue first.
