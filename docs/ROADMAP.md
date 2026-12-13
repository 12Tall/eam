# EAM — Roadmap

Each phase ends with something that works end to end. Historical status as of 2026-11-20 (v0.4).

The pre-deployment rename to EAM changes service, installer, topic and cryptographic
identifiers. Historical VM results below are retained as evidence for the earlier
build, not acceptance of the renamed Windows artifacts. Fresh isolated Windows
acceptance is still required; no migration of existing data or devices is provided.

## Phase 0 — Design ✅
- [x] Requirements Q&A, architecture, threat model (`DESIGN.md`)
- [x] Wire protocol spec (`PROTOCOL.md`)

## Phase 1 — MVP: enroll, inventory, escrow, web UI ✅ (code complete; Windows field test pending)
Agent (`agent/`)
- [x] Envelope seal/open (Ed25519 + NaCl box + zlib), replay/expiry rules, unit tests
- [x] Config + persisted state (DPAPI machine scope on Windows, ACL'd data dir)
- [x] MQTT 5 client: auto-reconnect with backoff, signed LWT re-sealed per connection, will on graceful stop
- [x] Enrollment loop (pending → approved/rejected, 60 s / 6 h retry)
- [x] Inventory: WMI hardware/OS/hotfixes/TPM/users/network, registry software (machine + per-user), Wi-Fi SSID, IP geolocation
- [x] BitLocker read (`Get-BitLockerVolume`) + recovery-key escrow with ack tracking
- [x] Commands: `ping`, `inventory.refresh`, `escrow.refresh`; command-id dedup + cached result resend
- [x] Offline accounting (powered-on time + wall clock) — threshold only *logged* in v0.1
- [x] Windows service install/uninstall/run, restart-on-failure recovery actions
- [x] Linux build with simulated platform for e2e tests

Server (`server/`)
- [x] `init`, `info`, `create-user`, `create-token`, `serve`; first admin from env (Docker)
- [x] MQTT worker: enroll, hello, heartbeat, inventory, escrow, cmd ack/result, LWT; command dispatcher with resend; server heartbeats
- [x] SQLite models; recovery keys AES-256-GCM encrypted with KEK (AAD bound to device + protector)
- [x] Web UI: login, devices (search/filter/auto-refresh), device detail (8 tabs), approvals with duplicate-serial hint, tokens + agent-config download, recovery-key reveal (audited), commands, users, audit log, settings/policy
- [x] Roles viewer/operator/admin, CSRF tokens, EN/中文 switch, dark mode, responsive
- [x] Dockerfile + docker-compose (optional local Mosquitto profile)

Security hardening (added 2026-11-19)
- [x] Protocol v2: rotating per-device topic tags (no device id in topics, envelopes or client ids), anonymous enrollment, 1 KiB padding buckets
- [x] TLS for every broker incl. dev/test (private test CA, `broker_ca` in agent config, `EAM_BROKER_CA` on the server)
- [x] Server database encrypted at rest (SQLCipher, key derived from KEK; historical automatic plaintext conversion retired by M1)

Verification
- [x] Go unit tests, `GOOS=windows go vet`, Windows cross-compile
- [x] Cross-language crypto vectors (Go ↔ Python, byte-identical for uncompressed)
- [x] Server unit tests (flow, replay/forgery, LWT, roles, CSRF, i18n coverage)
- [x] E2E on Linux: real server + real agent + TLS Mosquitto + broker spy (`make e2e`)
- [ ] Dedicated Windows VM (`make winvm-test`): service install, real WMI/registry inventory, commands, crash→restart, DPAPI state + ACL, uninstall
- [ ] BitLocker escrow on real BitLocker (needs a VM/PC with TPM + BitLocker enabled)

## Phase 2 — Lock & BitLocker ✅ (verified on Windows 11 + vTPM, 2026-11-19)
- [x] Capability detection (edition, TPM ready, BitLocker module, MDM bridge, container)
- [x] `bitlocker.enable` with escrow-before-encrypt (TPM + recovery password, used-space-only option)
- [x] `bitlocker.rotate` (new key escrowed + acknowledged before old keys are removed)
- [x] `lock.recovery` (+ pre-boot recovery message, applied by restarting BDESVC), `lock.os`, `unlock`, `power.*`, `message.show`
- [x] Commands execute strictly in order (single worker)
- [x] Lost-mode macro in the UI (mark LOST → lock.os → lock.recovery / shutdown), dry-run by default, confirm for real runs
- [x] Offline auto-lock with clock-rollback/clock-jump guards, 75 %/24 h user warning, `offline_lock` event on reconnect
- [x] Dry-run for every action, preconditions evaluated in dry-run, `dry_run_only` honoured
- [x] Windows 11 VM with vTPM (`make winvm-test2`): dry-runs, enable, rotate, lock.os/unlock, reboot,
      recovery lock → BitLocker recovery screen → escrowed key typed → unlock (TPM restored, key rotated),
      TPM unlock after reboot, offline auto-lock with server stopped — VM restored to snapshot `clean`
- [ ] Field test on physical hardware (real TPM, Secure Boot, OEM firmware)

## Phase 3 — Data & erase ✅ (verified on Windows 11, 2026-11-20)
Server
- [x] Public file endpoint in the server process: HTTPS on `:8443`, self-signed P-256 cert pinned by agents,
      `GET/PUT /v1/transfer/{id}` with HMAC-derived bearer tokens (never stored), per-device, limited uses + lifetime
- [x] Public IP detection (ipify + 2 fallbacks) and router WAN IP via UPnP IGD; CGNAT / double-NAT / mismatch
      warnings; host override (DDNS) + public port in Settings; `{url, cert_sha256}` in `server.heartbeat`
      (re-sent to all devices when it changes)
- [x] Files at rest encrypted (AES-256-GCM records, per-blob key from the KEK): pushed files, agent builds, rescues
- [x] UI: Files tab (htmx browser, select → rescue), Data & erase tab (rescues with countdown, reveal link/password
      (audited), download, push file, agent update, wipe forms with typed host-name confirmation), agent builds
      + "deploy to all" under Settings, EN/中文
Agent
- [x] `file.push` (pinned TLS, SHA-256 + size verified, atomic rename, never into the agent's own folders)
- [x] `script.run` (PowerShell/cmd as SYSTEM, UTF-8 capture, exit code, job-object tree kill on timeout/cancel)
- [x] `agent.update` (download, verify, self-test, rename-swap, restart via SCM recovery; `agent.updated` event)
- [x] `fs.list` (drives, 500/page, hidden/system flags)
- [x] **Spike done**: file.kiwi API v2 + RFC 8188 in Go, byte-identical to `wormhole-crypto` (used by `@file-kiwi/node`)
- [x] `fs.rescue` → WinZip AES-256 zip (streamed, 7-Zip verified), to file.kiwi or to the server; locked files,
      links and cloud placeholders skipped and reported
- [x] `wipe.crypto` (random never-escrowed password, all other protectors removed, escrow blocked, server destroys
      its copies), `wipe.mdm` (`doWipeProtectedMethod`), `wipe.selective` (globs, protected paths, overwrite)
- [x] `cancel` + an immediate lane for read-only actions
Verification
- [x] Go unit tests (AES zip vs 7-Zip, ECE vectors, fake file.kiwi, pinned endpoint, wipe guards, cancel, timeouts)
- [x] Server tests (tokens, endpoint, sealed rescue secrets, key destruction only after a real erase, NAT logic)
- [x] E2E on Linux: push, script, browser, rescue to server + fake file.kiwi (opened with 7-Zip), self-update
      by re-exec, cancel, all three wipes; broker spy finds no passwords, keys or file contents
- [x] Windows 11 VM (`make winvm-test3`, 36/36, 2026-11-20): push to a non-ASCII path (hash checked in the guest),
      PowerShell/cmd as SYSTEM with UTF-8 output, timeout kills the child process tree, file browser, rescue to the
      server and to a (fake) file.kiwi over the LAN — both opened with 7-Zip, locked file skipped and reported —,
      cancel, self-update restarted by the service manager, selective wipe (read-only files, system paths refused),
      MDM wipe (screen: "Resetting this PC"), crypto-erase of an encrypted C: → the old escrowed key is rejected by
      the BitLocker recovery screen ("The recovery key is incorrect"); VM restored to snapshot `clean`
- [x] Live file.kiwi check (2026-11-20, with the user's OK; `EAM_FILEKIWI_LIVE=1 go test ./internal/rescue -run Live`):
      a 64 KB random AES-ZIP uploaded by the Go client; file.kiwi's own web page decrypted the file name and the
      downloaded file was byte-for-byte the same size and a valid AES-256 ZIP (7-Zip)

## Phase 4 — Hardening & production ✅ (verified on Windows 11, 2026-11-20)
Tamper resistance (`make winvm-test4`, 21/21)
- [x] Service DACL: administrators may only query the agent and guard services (no stop / config / delete /
      permission change); service registry keys and the program folder read-only for them; data folder
      readable, only `inbox\` writable; everything owned by SYSTEM
- [x] Guard service (`EAMGuard`, own copy of the binary): restarts a stopped agent, resets a changed start
      type, re-creates a deleted service; the agent re-creates/starts the guard every minute
- [x] Update rollback: the guard restores `eam-agent.exe.old` when an updated agent does not stay running
      (VM: a build that crashes at start was rolled back in < 2 min, console told)
- [x] Per-device uninstall code (HMAC of the KEK, only its hash travels to the agent; reveal audited);
      `eam-agent uninstall --code`, 5 wrong codes per hour, every wrong code reported
- [x] Tamper alerts (service stopped / restarted by the guard / start type changed / deleted / wrong codes /
      rollbacks) on the device page, device list and filter; "silent" devices (not seen for N days, policy)
Installer & signing (`make winvm-test5`, 9/9)
- [x] MSI built on Linux (`wixl`): `msiexec /i eam-agent.msi CONFIG=...`; `msiexec /x` needs `UNINSTALLCODE` on
      protected agents (fails with 1603 and rolls back otherwise)
- [x] Code signing on Linux (`osslsigncode`, `make package SIGN_PFX=...`); test certificate generator
- [x] Publisher pinning: a signed agent accepts updates only if they are validly signed by the same publisher
Keys, backup, broker, location
- [x] Server key rotation: key generations, `server.rotate` signed with the trusted key, devices switch and then
      reject the old key; stragglers switch on their next hello (unit, e2e, Windows VM)
- [x] Encrypted backup / restore of the data directory (Argon2id + AES-256-GCM)
- [x] Private EMQX (`--profile private-broker`): agents sign in with tag + link-key HMAC, the server answers
      EMQX's HTTP authn/authz hooks: own topics only, no `#`, enrolment-only for unknown clients (`make e2e-emqx`
      against real EMQX 5.8) — chosen instead of per-device mTLS: no certificates to issue, rotates daily
- [x] Windows Location behind `policy.location_windows` (System.Device.Location as SYSTEM; the reason is reported
      when there is no fix — in the VM: device consent "Deny")
- [x] Historical small schema helper (automatic missing-column additions; replaced by M1's explicit offline policy)
## Production-readiness follow-up (current)

Design and acceptance contracts: [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).
The production target is approved; this does not mark the following implementation or release gates complete.
B1 was published in `ba1b774`; its [exact-commit CI passed](https://github.com/12Tall/eam/actions/runs/49113159332).
B2a was published in `b181672`; its [exact-commit CI passed](https://github.com/12Tall/eam/actions/runs/49114330439).
B2b was published in `c4ac0bb`; its [exact-commit CI passed](https://github.com/12Tall/eam/actions/runs/49118795762).
M1 was published in `e7ddef9`; its [exact-commit CI passed](https://github.com/12Tall/eam/actions/runs/49126016534).
N1 is implemented and locally verified (194 Python tests passed, 1 expected skip), pending publication/exact-commit CI.
These do not imply whole-system recovery or real notification-delivery acceptance.

- [x] Backup configuration coverage, active-key source consistency and shared restore preflight (B1)
- [x] Offline recovery verification in a private temporary directory (B2a)
- [x] Coordinated live-backup consistency within the documented single-host scope (B2b)
- [x] Explicit schema versions, ordered migrations and failure recovery (M1)
- [ ] Durable alert outbox, bounded retries and delivery status (N1)
- [ ] Health, retention, capacity targets and reproducible release evidence (O1)
- [ ] Production broker/authentication/signing decisions and fresh Windows acceptance

## Phase 5 — Operations (historical implementation status)
- [x] Alerts: unique secret channel id + push (ntfy-compatible) for lost-online / tamper / self-lock /
      agent-removed / wipe-done; off by default, on-prem capable (`notify.py`, Settings → Alerts)
- [x] Agent runs silently: SYSTEM service in session 0, every child process spawned with no window
      (install/update/guard included) — honest name + Authenticode signature kept (not AV evasion)
- [x] Scheduled encrypted backups + retention (Settings → Backups; `EAM_BACKUP_*`), manual "Back up now"
- [x] Optional one-time code for wipes, delivered to the alert channel (not TOTP)
- [x] Lost-device helpdesk runbook + deploy checklist, EN/中文 (`docs/RUNBOOK.md`)
- [ ] Email/webhook variants of alerts if ntfy does not fit
- [x] Housekeeping of old rescues/blobs/inventory snapshots: daily sweep removes expired transfer tokens
      and orphan/soft-deleted blob files always; opt-in `rescue_keep_days` auto-deletes old rescues;
      inventory snapshots capped per device (`snapshots_kept`). Settings → Storage & cleanup + "Clean up now"

Not done (by decision or needs real-world input)
- [ ] 2FA for admins: declined (TOTP not wanted); a simple emailed/pushed OTP can be added if asked
- [ ] A purchased code-signing certificate (OV/EV) + timestamping in the release pipeline (pipeline ready)
