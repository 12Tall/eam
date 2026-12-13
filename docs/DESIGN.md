# EAM — System Design

Implementation baseline: v0.4 · Scope: Windows 10/11 endpoints, < 500 devices

Production reliability contracts and release gates: [Production readiness](PRODUCTION-READINESS.md).
That specification distinguishes implemented behavior, planned work and decisions still required before production.

## 1. Goals

| # | Goal | Notes |
|---|------|-------|
| G1 | Background agent on every Windows PC, starts automatically, survives reboots | SYSTEM service, auto-start, auto-restart on failure |
| G2 | Server sees device + user inventory | hardware, OS/patches, BitLocker/TPM, users/sessions, software, network, location |
| G3 | Remote **lock** of a lost device | force BitLocker recovery, OS lock + disable logins, shutdown, enable BitLocker |
| G4 | Remote **erase** | crypto-erase, Windows MDM RemoteWipe (factory reset), selective folder wipe |
| G5 | BitLocker recovery keys escrowed to the server | no lock action may run unless the key is escrowed |
| G6 | Data transfer | rescue files (password zip → file.kiwi), remote file browser, push files, run scripts |
| G7 | Web admin with roles | viewer / operator / admin, English + 简体中文 |
| G8 | Works with the server **behind NAT** and over a **public MQTT broker** | nothing on the broker is trusted |

Non-goals (for now): macOS/Linux agents, multi-tenant SaaS, Intune/AD integration, > 5k devices.

## 2. Architecture

```
                 ┌──────────────────── Office LAN (behind NAT) ─────────────────────┐
  Admin browser  │  eam-server (Docker, Python)                                    │
  ─────────────► │   ├─ Admin UI  http://<lan-ip>:8080   (LAN only, never forward)  │
                 │   ├─ Agent file endpoint https://:8443 (self-signed, pinned) ◄───┼── router static
                 │   │     phase 3: pushes, updates, optional direct rescue upload  │   port-forward
                 │   ├─ MQTT worker  ──── outbound TLS ────┐                        │   WAN:8443→8443
                 │   ├─ Public-IP detector (ipify + UPnP)  │                        │
                 │   └─ SQLite  ./data/eam.db              │                        │
                 └─────────────────────────────────────────┼────────────────────────┘
                                                           ▼
                                      broker.emqx.io:8883  (public, UNTRUSTED)
                                                           ▲
             ┌─────────────────────────────────────────────┴──────────────┐
             │  Windows PC: eam-agent.exe  (Go, Windows service, SYSTEM)  │   × N
             │   outbound only: MQTT/TLS 8883 · HTTPS → file endpoint,    │
             │   file.kiwi (rescue), ipinfo.io (public IP + geo)          │
             └────────────────────────────────────────────────────────────┘
```

Key property: **both the server and the agents are MQTT clients**, so neither needs an inbound
port for control traffic. Only bulk *downloads to devices* (installers, updates, large scripts)
need the port-forwarded HTTPS endpoint, because file.kiwi rejects executable file types.

### 2.1 Components

| Component | Tech | Responsibility |
|-----------|------|----------------|
| `agent/` | Go 1.26, `golang.org/x/sys/windows`, `eclipse/paho.golang` (MQTT 5), WMI via `yusufpapurcu/wmi` | service lifecycle, enrollment, inventory, escrow, command execution, offline auto-lock |
| `server/` | Python 3.13, FastAPI, Jinja2 + htmx, SQLModel on SQLCipher (encrypted SQLite), aiomqtt, PyNaCl, cryptography | device registry, command queue, key escrow vault, web UI, roles, audit, i18n |
| Broker | public broker (prototype) or supported private EMQX (§3.6) | message transport only |
| file.kiwi | external | rescue uploads (AES-256 password zip, link + password returned over E2E MQTT) |

### 2.2 Why this split
- **Go agent**: single static `.exe`, no runtime to install, good Windows API access, easy cross-compile from Linux.
- **Python server**: fastest to iterate on the admin UI and business logic; < 500 devices is far below any Python/SQLite limit (WAL mode, a few writes/second).
- **Language-neutral protocol**: JSON + NaCl primitives (Ed25519, X25519/XSalsa20-Poly1305) that are byte-compatible between Go `x/crypto` and PyNaCl. Cross-language test vectors live in `testdata/vectors/`.

## 3. Security model

### 3.1 Threats and mitigations

| Threat | Mitigation |
|--------|------------|
| Anyone on the public broker reads traffic | TLS to the broker, **and** every payload is `crypto_box`-encrypted to the recipient (E2E); message kind, compression flag and padding are inside the ciphertext |
| Broker observer tracks devices (metadata) | No device id on the wire: rotating daily per-device tags (HMAC of a device↔server link key) in topics, envelope `src`/`dst` and MQTT client ids; anonymous enrollment (ephemeral key, identity inside the ciphertext); 1 KiB padding buckets |
| Anyone publishes fake commands (e.g. "wipe") | Every message is Ed25519-signed; agents accept commands only from the server key baked in at install |
| Replay of an old command | Per-direction strictly increasing `seq`, envelope expiry, command-id dedup on the agent |
| Withheld/delayed command delivered later | Envelope `exp` (agent learns clock offset from signed server heartbeats) + `seq` ordering |
| Stolen installer used to enrol rogue devices | Enrollment token (hashed at rest, expiring, revocable) **and** admin approval |
| Device thief keeps the laptop offline | Offline auto-lock: after N days without verified server contact, agent forces BitLocker recovery locally |
| Thief removes the disk | BitLocker (agent can enable it, escrow first) |
| Local admin user stops/uninstalls agent | Service DACL (admins may only query), read-only service registry key and program folder, guard service, per-device uninstall code, tamper + "silent device" alerts (§3.4). *A determined local admin can still take ownership and remove it — accept and alert.* |
| Server DB copied / backup leaked | Whole database encrypted with SQLCipher (AES-256, key derived from the KEK); recovery keys additionally AES-256-GCM encrypted with the KEK (bound to device + protector); reveal requires admin and is audited. For real protection keep the KEK out of `data/` (`EAM_KEK` env / secret store) |
| Admin UI attacked from internet | UI binds to LAN only; only the agent file endpoint is port-forwarded, and every request there needs a short-lived token issued inside a signed command |
| File tampering on push/update | SHA-256 of the file is part of the signed command; agent verifies before use (+ Authenticode check for updates, phase 4) |

### 3.2 Residual risks (accepted for the prototype — revisit before production)
1. **Public broker metadata**: device identities are hidden (rotating tags), but observers still see per-day tags, timing, size buckets and client IP addresses. Content is safe.
2. **Public broker DoS**: anyone can flood our topics or connect with our client ids to kick us off. Private EMQX with HMAC authentication + ACLs is already available (§3.6); production selection remains a release gate.
3. **No 2FA** (by decision): a phished admin password can wipe the fleet. Mitigated by LAN-only UI and audit log. Strongly recommend adding TOTP before production.
4. **Server compromise = fleet compromise**: the server signing key can issue any command. Back up `data/` offline; consider an offline "dangerous-action" key later.
5. **Losing the server keys = losing the fleet**: agents trust exactly one server key generation. **Back up the
   data directory** (`python -m eam_server backup`, encrypted). Keys can be rotated (§3.5); a *lost* key cannot be
   recovered.

### 3.3 Key inventory

| Key | Where | Purpose |
|-----|-------|---------|
| Server Ed25519 signing key | `data/keys.json` (0600) | signs everything sent to agents |
| Server X25519 box key | `data/keys.json` | agents encrypt to it |
| KEK (32 bytes) | `data/kek.key` or env `EAM_KEK` | encrypts recovery keys; derives the database key |
| Database key | HMAC(KEK, "eam/db/v1"), never stored | SQLCipher key for `eam.db` |
| Link keys | derived per device (box shared key), never stored on the wire | rotating topic tags |
| Test broker CA | `deploy/tls/`, `.vm/tls/` (CA private key discarded after signing) | TLS for dev/test brokers |
| Session secret | `data/keys.json` | signs admin web session cookies |
| Device Ed25519 + X25519 keys | `C:\ProgramData\EAM\state.bin`, DPAPI machine-scope + SYSTEM-only ACL | identify + decrypt on the device. (TPM-backed keys: later; TPMs don't do Ed25519.) |
| Enrollment token | agent config file; server stores SHA-256 only | gate enrollment |
| Endpoint TLS cert | `data/endpoint.crt/key` | self-signed P-256, fingerprint delivered via signed MQTT → agents pin it |
| Blob keys | HMAC(KEK, "eam/blob/v1\|" + id), never stored | files at rest in `data/blobs/` |
| Transfer tokens | HMAC(KEK, "eam/transfer/v1\|" + id), never stored | bearer token of one download/upload, sealed inside the command |
| Rescue ZIP password | generated on the device, returned inside the E2E channel, stored sealed (AES-GCM, KEK) | reveal is admin-only and audited |
| file.kiwi key | generated on the device per upload, only in the link fragment | E2E encryption on file.kiwi |

### 3.4 Tamper resistance (phase 4)

| Measure | Detail |
|---------|--------|
| Service DACL | `EAM` and `EAMGuard`: SYSTEM full control; Administrators, interactive and service users only query (`sc stop/config/delete` → access denied) |
| Registry | `HKLM\SYSTEM\CurrentControlSet\Services\EAM*`: SYSTEM full, Administrators/Users read (cannot set `Start=4`) |
| Files | `Program Files\EAM` SYSTEM full, Admins/Users read+execute; `ProgramData\EAM` SYSTEM full, Admins read; `inbox\` writable (uninstall requests); owner SYSTEM |
| Guard | `EAMGuard` runs its own copy (`eam-guard.exe`) every 15 s: restarts a stopped agent, resets the start type, re-creates a deleted service, rolls back an update whose binary does not stay running (`update.pending` + 3 failed checks → `eam-agent.exe.old` back). The agent re-creates/starts the guard every minute and refreshes its binary after a successful update |
| Uninstall code | `XXXX-XXXX-XXXX-XXXX` = base32(HMAC(KEK, "eam/uninstall-code/v1\|" + device id)); the agent only stores SHA-256 of it (`policy.uninstall_hash`). `eam-agent uninstall --code` (or `msiexec /x … UNINSTALLCODE=`) hands it to the running agent, which removes the guard, restores the default permissions and deletes its service. 5 wrong codes per hour; every wrong code is an alert |
| Alerts | `tamper.service_stopped` (agent, on a non-shutdown stop), `tamper.restarted` / `tamper.start_type` / `tamper.service_deleted` / `update.rollback` (guard, via `guard-events.jsonl`), `tamper.uninstall_rejected`; shown on the device, in the list and the "Alerts" filter. Devices not seen for `silent_days` are flagged "silent" |
| Publisher pinning | A validly Authenticode-signed agent accepts an `agent.update` only if the new binary is validly signed by the same subject |

What it does not stop: an administrator who takes ownership (or runs code as SYSTEM, e.g. PsExec)
can still remove everything — the VM test shows the guard repairing such changes and the console
being told. The real protection of a lost device is BitLocker + recovery lock + crypto-erase.

### 3.5 Server key rotation (phase 4)

`python -m eam_server rotate-keys` or Settings → Server identity → Rotate creates generation *n+1*
(`keys.json: generations[], current_gen`). A device stores its generation (`device.server_gen`). On
every hello of a device below the current generation the server sends `server.rotate {gen, sign_pub,
box_pub}`, sealed and signed with the generation the device still trusts. The agent persists the new
keys, switches its link key (new topic tags, new client id) and from then on rejects anything signed
with the old key. The server indexes tags of every generation ≥ the device's, so stragglers that were
offline for months still get in and switch. New agent configs carry the current generation; enrollment
accepts any generation. Old generations can be dropped from `keys.json` once no device uses them
(Settings shows devices per generation).

### 3.6 Private broker (phase 4)

`deploy/emqx/` + `docker compose --profile private-broker`: EMQX 5 with TLS only and HTTP
authentication/authorization against the EAM server (`/mqtt/auth`, `/mqtt/acl`, shared secret
`EAM_BROKER_HOOK_SECRET`). The server signs in with `EAM_BROKER_USERNAME/PASSWORD` (superuser). Agents
with `"broker_auth": "eam-hmac"` sign in with username = their current topic tag (= client id without
`eam-`) and password = base64url(HMAC-SHA256(link key, "eam/mqtt/v1|" + tag)[:24]) — derived from
keys both sides already have, so nothing is issued or stored, and it rotates daily with the tag. ACL:
an agent may publish `…/t/<tag>/up|lwt` and subscribe `…/t/<tag>/down` for tags of its own device, and
publish the enroll topic; an unknown (enrolling) client only its own tag + enroll; nobody may
subscribe to `#`. Chosen over per-device client certificates because it needs no certificate
lifecycle and keeps the broker unable to link a device's days together without the server.

## 4. Device lifecycle

```
 install ──► [unenrolled] ──enroll.request──► server: PENDING ──admin approves──► ACTIVE
                  ▲                                  │ reject                      │ mark lost
                  │ new keys on reinstall            ▼                             ▼
                  └──────────────────────────── REJECTED                  LOST (lock/wipe allowed,
                                                                           UI highlights)
                                                        ACTIVE/LOST ──retire──► RETIRED (keys kept)
```

- **Install**: `msiexec /i eam-agent.msi CONFIG=C:\path\eam-agent.json /qn` (signed MSI, `make package`) or
  `eam-agent.exe install --config eam-agent.json`, which copies itself to
  `C:\Program Files\EAM\`, writes config to `C:\ProgramData\EAM\`, registers the service
  (auto-start, restart-on-failure ×3), starts it. Config is produced by the server's
  *Enrollment tokens* page (broker URL, topic prefix, server public keys, token).
- **Device id** = `base32(sha256(device_ed25519_pub)[:15])`, 24 chars. Both sides can compute it,
  so the agent can subscribe to its own topic before approval.
- **Reinstall** produces new keys → new device id → new pending device. The UI flags pending
  devices whose serial number matches an existing device ("replace" merges them).

## 5. Inventory

| Area | Source (Windows) |
|------|------------------|
| Hardware | WMI `Win32_ComputerSystem`, `Win32_BIOS` (serial), `Win32_Processor`, `Win32_PhysicalMemory`, `Win32_DiskDrive`, `Win32_LogicalDisk` |
| OS | `Win32_OperatingSystem` (caption, version, build, install date, last boot), `Win32_QuickFixEngineering` (hotfixes) |
| BitLocker | `Get-BitLockerVolume` (PowerShell, read-only) → volumes, status, method, protector ids/types |
| TPM | WMI `root\cimv2\Security\MicrosoftTpm` `Win32_Tpm` |
| Users | `Win32_ComputerSystem.UserName` (console user), `Win32_UserAccount` (LocalAccount=TRUE), `Win32_NetworkLoginProfile` (last logon), `Win32_ComputerSystem.PartOfDomain/Workgroup` |
| Software | Registry `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (64 + WOW6432Node) |
| Network | `Win32_NetworkAdapterConfiguration` (IPEnabled), `netsh wlan show interfaces` (SSID; Win11 24H2 may require location permission) |
| Location | `ipinfo.io/json` (public IP + city/lat/lon). With policy `location_windows`: Windows location platform (`System.Device.Location`, Wi-Fi/cell/GNSS) as SYSTEM; precise coordinates replace the IP ones (accuracy shown). Needs location services allowed on the PC (Settings → Privacy → Location or GPO); otherwise the reason (status, permission, `lfsvc`, device consent) is listed under inventory errors |

Full inventory every `inventory_s` (default 6 h) and on demand; a small heartbeat every
`heartbeat_s` (default 300 s). Payloads are zlib-compressed before encryption (software lists
compress ~10×), keeping messages far under the broker's 1 MB limit.

## 6. Lock, unlock and BitLocker (phase 2)

**Invariant: never perform an action that could leave a volume inaccessible unless a recovery
password for that volume is escrowed *and acknowledged* by the server.** The agent tracks the
set of protector ids the server has acked (`escrow.ack`).

| Action | Implementation | Undo |
|--------|----------------|------|
| `bitlocker.enable` | ensure TPM ready → add RecoveryPassword protector → **escrow, wait for ack** → add TPM protector → `Enable-BitLocker -EncryptionMethod XtsAes256` (full disk if the disk was used before, otherwise used-space-only) | `bitlocker.disable` (admin) |
| `bitlocker.rotate` | add new RecoveryPassword → escrow + ack → delete old RecoveryPassword protectors. Run automatically after every recovery unlock | — |
| `lock.recovery` (**strongest reversible lock**) | check escrow ack → set pre-boot recovery message ("This device is reported lost, contact …", FVE policy registry `RecoveryKeyMessageSource/RecoveryKeyMessage`, verify on VM) → `manage-bde -forcerecovery C:` (removes TPM protectors) → reboot. Device then stops at the BitLocker recovery screen; only the escrowed 48-digit key opens it | IT reads key from UI → user types it → agent comes online, receives `unlock` → re-adds TPM protector → rotates recovery password |
| `lock.os` | set logon legal notice (lost-device text) → disable all enabled local accounts (remember which) → log off all sessions (`WTSLogoffSession`) | `unlock` re-enables remembered accounts, clears notice |
| `power.shutdown` | `shutdown /s /f /t 0` (keys leave RAM) — can be chained after either lock | — |
| `lost.mode` | UI macro: mark LOST + `lock.os` + `lock.recovery` + shutdown, and keep re-sending until acked | — |
| **offline auto-lock** | if `offline_lock_days` > 0 and no verified server message for that long → `lock.recovery` locally. Offline time = max(wall-clock delta, accumulated *powered-on* offline time) so rolling the clock back doesn't help. Warn the user 24 h before (`msg *`) | as `lock.recovery` |

Pitfall noted: **never delete all key protectors / never `Suspend-BitLocker` on a lost device** —
BitLocker then protects the volume with a *clear key* (readable without any secret).

Implementation notes (phase 2, agent v0.2):
- Commands execute **strictly one at a time in arrival order** (single worker), so lost mode's
  `lock.os` always completes before `lock.recovery` reboots the machine.
- Every action supports dry-run; preconditions are evaluated in dry-run too, so a dry run tells
  the admin whether the real run would be refused (e.g. "no escrowed recovery password").
- `lock.os` persists the accounts it disables and the previous sign-in notice **before** changing
  anything; `unlock` restores exactly that set, re-adds the TPM protector if it is missing, rotates
  the (now disclosed) recovery password and clears the recovery-screen message.
- Offline auto-lock: powered-on offline time alone can trigger it (immune to clock rollback); the
  wall-clock delta can trigger it only together with ≥ min(threshold/10, 1 h) of powered-on offline
  time, so a clock that jumps forward cannot lock out a user. It queues `lock.os` + `lock.recovery`
  locally, warns the user at 75 % of short thresholds / 24 h before long ones, and reports an
  `offline_lock` event at the next connection.
- Escrow is re-sent whenever the set of recovery protectors changes (also removals), so the server
  marks rotated-away keys *superseded*.
- The pre-boot recovery message (FVE policy `RecoveryKeyMessageSource=2` / `RecoveryKeyMessage`) is
  copied into the boot metadata only when the BitLocker service starts (boot or service restart);
  a registry write or `gpupdate` alone is not enough (verified in the VM). The agent therefore
  restarts `BDESVC` after setting the message — works offline too (offline auto-lock).
- The BitLocker recovery screen powers the PC off after ~1 minute without input — fine for a lost
  device; the helpdesk process is: power on, type the key shown in the console, then send `unlock`.

## 7. Erase (phase 3)

| Action | Implementation | Result |
|--------|----------------|--------|
| `wipe.crypto` | for every BitLocker volume: add a random RecoveryPassword that is **never sent anywhere**, delete all other protectors (TPM, old passwords), overwrite in-memory copy → server marks escrowed keys `destroyed` → immediate reboot. Optional: also `cipher /w` on non-encrypted volumes. Requires volumes fully encrypted (`FullyEncrypted`) | Data is unrecoverable in seconds; device shows BitLocker recovery forever; reinstall needed |
| `wipe.mdm` | WMI `root\cimv2\mdm\dmmap` → `MDM_RemoteWipe` (ParentID `./Vendor/MSFT`, InstanceID `RemoteWipe`) → `doWipeProtectedMethod` (continues after power loss). Must run as SYSTEM — the agent is | Factory reset, device reusable, agent gone |
| `wipe.selective` | delete admin-chosen paths (e.g. `C:\Users\*\Documents`), optionally overwrite before delete. Without BitLocker, files remain forensically recoverable — UI warns | Device stays usable |

Recommended lost-device flow in the UI: **Mark lost → (optional) Rescue files → Crypto-erase or MDM wipe.**

Implementation notes (phase 3, agent v0.3):
- A real wipe needs the admin to type the device's host name; the server then sets
  `params.confirm = device_id`, and the agent refuses unless that equals its own id (two independent
  checks). Dry runs need no confirmation and report exactly what would happen.
- `wipe.crypto` refuses unless the OS volume is `FullyEncrypted` (used-space-only encryption still in
  progress could leave readable sectors); other volumes that are not fully encrypted are left alone and
  reported as `not_eligible`. Data volumes are erased first, the OS volume last, then the PC reboots
  after 10 s. Before touching anything the agent sets `Wiped` in its state: from then on it never
  escrows a recovery password again (the random one must not leave the machine), checked both before
  and after reading the keys. The PowerShell that adds the random password never writes it out.
- On a successful real `wipe.crypto` the server deletes the ciphertext of every escrowed key of the
  erased volumes (`destroyed`), so an old disk image cannot be opened with escrowed material either.
- `wipe.mdm` uses `doWipeProtectedMethod` through the WMI bridge (needs SYSTEM). The agent and all
  data disappear; the server records a `wiped` event.
- `wipe.selective` expands `*` per path segment and refuses drive roots, Windows, Program Files,
  ProgramData, Recovery, Boot, `Users\Default`, the agent's own folders, and every parent of those;
  `C:\Users` and `C:\Users\Public` themselves are refused but their contents may be deleted.
  Optional overwrite: one pass of AES-CTR keystream, `fsync`, then delete (read-only flags are
  cleared first). On SSDs overwriting is not a guarantee; BitLocker + crypto-erase is.

## 8. Data transfer (phase 3)

| Feature | Path |
|---------|------|
| Remote file browser | `fs.list` command → paged directory listing (500 entries/page) via MQTT; UI tree via htmx |
| Rescue files | `fs.rescue {paths}` → agent zips to a temp file with **AES-256 (WinZip AE-2)** and a random 24-char password → uploads to **file.kiwi** (`POST /v2/folders`, chunked presigned PUT, one chunk at a time) → sends `{link, password, size, sha256}` back over E2E MQTT. UI shows the link + password. Fallback target: server file endpoint |
| Push file | admin uploads file in UI → stored under `data/blobs/` → `file.push {url, token, sha256, dest}` → agent downloads from the endpoint (pinned TLS), verifies hash, writes file |
| Run script | `script.run {shell: powershell, inline ≤ 64 KB | url+sha256, timeout_s}` → stdout/stderr (truncated 256 KB) in result. Admin only |
| Agent update | `agent.update {url, sha256, version}` → download, verify, swap exe (rename-running-exe trick), restart service |

**file.kiwi constraints** (from its API v2 docs): rejects executable/script/installer MIME types
(so it is *only* used for rescue, never to push software); free download window ≈ 24 h for
files < 10 GB → admins must download promptly, the UI shows a countdown; max 10 files/folder
(we always upload one zip); the exact RFC 8188 record layout and `ske` key wrapping are not
documented → **spike in phase 3**: port the encryption from the official `@file-kiwi/node`
client. Our AES-256 password zip is the real confidentiality layer regardless, and the password
only ever travels inside the E2E-encrypted channel.

Implementation notes (phase 3, agent v0.3):
- **Endpoint**: the HTTPS app runs in the server process on `EAM_ENDPOINT_BIND:EAM_ENDPOINT_PORT`
  (default `0.0.0.0:8443`) with its own self-signed P-256 certificate (`data/endpoint.crt`, 10 years).
  It serves only `/v1/ping` and `/v1/transfer/{id}`; no access log (paths carry ids only, the token
  is a header anyway). Admins set an optional public host name (DDNS) and the public port (the one
  forwarded on the router) under Settings; empty host = detected public IP.
- **Files at rest**: pushed files, agent builds and rescued zips are stored in `data/blobs/<id>`,
  encrypted with AES-256-GCM in 1 MiB records (per-blob key = HMAC(KEK, id), final-record flag
  in the AAD against truncation).
- **Rescue archive**: WinZip AES-256 (AE-2: PBKDF2-HMAC-SHA1 ×1000, AES-CTR with a little-endian
  counter, HMAC-SHA1-80), deflate inside, already-compressed types stored. Streamed with data
  descriptors (zip64-capable), so nothing but the archive touches the disk (`<data>\tmp`, ACL'd,
  deleted afterwards). Links/junctions are not followed, OneDrive placeholders are skipped (reading
  them would download them), files in use are skipped; all skips are listed in
  `_rescue_report.txt` inside the archive. Password: 24 random characters (~143 bits). Opens in
  7-Zip/WinRAR, not in Windows Explorer's built-in ZIP.
- **file.kiwi** (spike done): API v2 `POST /v2/folders` → presigned S3 `PUT`s, one chunk at a time
  (first, last, rest) → `GET …/upload-status`, re-sending missing chunks. Each chunk is encrypted as
  its own RFC 8188 `aes128gcm` stream (64 KiB records) with a random 16-byte key; `ske` and the file
  name are encrypted with the same key; the key travels only in the link fragment
  (`https://file.kiwi/<folder>#<key>`). The Go implementation produces **byte-identical** output to
  `wormhole-crypto`'s `ece.js`, which `@file-kiwi/node` uses (`scripts/ece_crosscheck.mjs`), and a live
  upload was opened and downloaded through file.kiwi's own web page (2026-11-20). The
  folder title is a neutral `MM/DD WebFolder` and the file name `rescue-<time>.zip` — the host name
  is never sent. Declared MIME type `application/zip`.
- **Self-update**: download `eam-agent.exe.new`, verify SHA-256, run `eam-agent.exe.new selftest`
  (parses the config and decrypts the DPAPI state; must print the expected version), rename the
  running file to `.old`, move the new one in, report the result, then exit with a failure code so
  the service manager's recovery action starts the new file (non-crash failure actions are enabled
  at install). The new version reports `agent.updated` after its first hello and deletes `.old`.
  (A binary that passes the self-test but cannot reach the server stays installed; automatic
  rollback is a phase-4 watchdog task.)
- **Scripts**: written to `<data>\tmp\script-<id>\` (UTF-8 BOM, UTF-8 console output), run with
  `powershell -File` / `cmd /d /c`, every process they start is put into a job object so a timeout or
  `cancel` kills the whole tree.
- **Lanes**: read-only actions run at once beside the queue (a directory listing does not wait for a
  2-hour rescue upload); a `cancel` from the console stops a running command.

**Server endpoint discovery** (no tunnel): the server periodically detects its public IP via
`api.ipify.org` (+ `ifconfig.me` fallback) and via UPnP IGD `GetExternalIPAddress` from the
router. If the router's WAN IP is private or in `100.64.0.0/10`, the UI warns **"CGNAT — port
forwarding cannot work"**. The endpoint `{url: https://<ip>:<port>, cert_sha256}` is sent to
every device inside the signed, encrypted `server.heartbeat`, so changes of a dynamic IP
propagate within one heartbeat and the address is never published in clear on the broker.

### 8.1 Alerts (phase 5)

Optional high-signal notifications remain off by default. `data/notify.json` holds the secret channel,
push server (default `https://ntfy.sh`), enablement and a destination generation. Treat the channel
like a password; use a private ntfy service when required by the organisation's privacy policy.

Ordinary alerts now enter `notificationoutbox` in their business transaction; a serial background
worker sends ntfy-compatible HTTP requests outside SQL/file locks. Existing event sources are unchanged.
Scheduled backup failures have a separate enqueue transaction and retain a pre-commit loss window.
The MQTT/endpoint command queue is not this notification outbox and is not extended by N1.

Queued content is limited to category, server event time, hostname (or device ID) and fixed copy.
Public IPs, usernames, volume/path details, command output and credentials are excluded.
Destination references contain no channel or credential-bearing URL. HTTP client traces are redacted
only for notification requests, including the immediate confirmation-code/test path.

Approved policy: 24-hour validity, at most 12 attempts, exponential backoff from about one minute
with jitter and a one-hour normal cap. Terminal records become eligible for cleanup after seven days
AND event expiry. The 10,000-record total admission cap includes retained terminal records.
A full queue drops new notifications without later replay, preserves business transactions, and
increments a bounded diagnostic counter. All policy defaults live in `NotificationPolicy`.

Disabling pauses existing tasks but does not collect new ones; expiry continues. Destination rotation
cancels old pending/retry tasks without redirecting them. Already-started attempts may complete.
HTTP success means provider acceptance, not reading; ambiguous responses/restored backups can duplicate.
One-time confirmation codes and the manual test retain their immediate, non-durable path, never this queue.
See the [delivery contract](PRODUCTION-READINESS.md#5-durable-alert-delivery-contract)
and [operator guidance](RUNBOOK.md#durable-alert-delivery).

### 8.2 Scheduled backups (phase 5)

`EAM_BACKUP_DIR` + `EAM_BACKUP_PASSPHRASE` + `EAM_BACKUP_INTERVAL_H` (0 = manual) run an encrypted
recovery bundle (§ backup.py: Argon2id + AES-256-GCM) on a timer and keep the
newest `EAM_BACKUP_KEEP`. Settings → Backups shows the schedule and recent files and has a *Back up
now* button; a failed scheduled backup raises an alert. Point the folder at an off-site/cloud volume
and keep the passphrase separately with independently controlled access — the backup can hold the KEK and recovery keys.

The bundle includes the database, identities, active KEK (subject to `--no-kek`), complete blob files,
and optional endpoint TLS files and `notify.json`. Environment-provided KEKs take precedence over local files,
as at runtime. External deployment/broker configuration is managed separately, not silently included.
Verification and restoration share archive preflight; restoration refuses non-empty targets by default.
The coordinated producer briefly reserves writes while copying the database/configuration and pinning active blob files.
`EAM_BACKUP_SNAPSHOT_TIMEOUT_S` controls the admission/capture budget (default owned by Settings).
Compression, encryption and offline recovery verification happen after releasing the reservation; only a verified
candidate replaces a published backup. See [capture scope and storage requirements](PRODUCTION-READINESS.md#35-coordinated-snapshot-capture-b2b).
Archive verification, offline usability and live recovery acceptance remain separate evidence levels.

The database inside the `.eamb` is a consistent snapshot of `eam.db`, still SQLCipher-encrypted. For
*inspection/reporting* (not recovery) a plain, openable SQLite copy can be produced with
`python -m eam_server export-db --out FILE` (uses `sqlcipher_export`), or written automatically on each
scheduled backup via `EAM_BACKUP_PLAIN_DB`. That file is **unencrypted** — it exposes inventory, audit
and geolocation and the (still KEK-sealed) recovery-key ciphertext — so it must be guarded and is never
a substitute for the encrypted bundle.

### 8.3 Storage housekeeping (phase 5)

`housekeep.py` runs a daily sweep (and on *Settings → Storage & cleanup → Clean up now*) to bound the
growth of `data/`. Two tiers, so nothing recoverable disappears unasked:

- **Always safe** — expired download/upload tokens (`Transfer`, past expiry + 1 day), blob rows already
  soft-deleted, and orphan files in `blobs/` that have no row and are older than one hour (so a blob
  still mid-write is never touched).
- **Opt-in by age** — `policy.rescue_keep_days > 0` deletes rescue records and their server-side zips
  older than N days; a rescue zip can be the only copy of someone's files, so the default is 0 (keep).

Inventory snapshots are capped per device by `policy.snapshots_kept` (default 30, applied in
`record_inventory`). Recovery keys and audit logs are the fleet's security record and are never swept.

## 9. Server

### 9.1 Roles

| Permission | viewer | operator | admin |
|------------|:-:|:-:|:-:|
| View devices, inventory, command history | ✓ | ✓ | ✓ |
| Refresh inventory, ping, show message | | ✓ | ✓ |
| Lock / unlock / shutdown / mark lost | | ✓ | ✓ |
| Approve/reject enrollments, manage tokens | | | ✓ |
| Reveal recovery keys | | | ✓ |
| Wipe (any), run script, push file, browse/rescue files, agent update | | | ✓ |
| Manage users, view audit log | | | ✓ |

Every state-changing request is written to `audit_log` (actor, action, target, details, client IP).

### 9.2 Data model (SQLite + SQLCipher, WAL)

The database file is encrypted as a whole. Fresh databases use the ordered schema registry.
Existing databases are validated before startup writes; they are not silently patched or converted from plaintext.
`db-status` is read-only; `migrate --offline --backup FILE` requires stopped services and a new verified recovery bundle.
Unknown/newer schemas or mismatched migration history are rejected without business-data writes.
See the [schema contract and supported baseline](PRODUCTION-READINESS.md#4-database-migration-contract).

| Table | Key columns |
|-------|-------------|
| `user` | username, password_hash (argon2id), role, lang, disabled |
| `enrolltoken` | token_hash, label, expires_at, max_uses, uses, revoked |
| `device` | id, status, hostname, serial, sign_pub, box_pub, last_seq_in, next_seq_out, online, last_seen, agent_version, os, current_user, public_ip, geo, bitlocker_summary, inventory (JSON), policy (JSON) |
| `inventorysnapshot` | device_id, collected_at, data (JSON) — last `snapshots_kept` kept (default 30) |
| `recoverykey` | device_id, mount, protector_id, ciphertext, nonce, created_at, destroyed_at, reveal_count |
| `command` | id (uuid), device_id, action, params, dry_run, status (queued → sent → acked → running → succeeded/failed/expired/cancelled), created_by, timestamps, result |
| `auditlog` | ts, actor, action, target, detail, ip |
| `deviceevent` | device_id, ts, kind, detail |
| `eam_schema_history` | version, source_version, migration_id, checksum, applied_at; committed with user_version |
| `notificationoutbox` | event_id, category, subject, opaque destination, status, attempts, expiry, lease and terminal-retention times |
| `notificationstate` | singleton overflow counter and last-overflow time; no alert body |

### 9.3 Command delivery
Commands are rows first, messages second. The MQTT worker sends queued commands to online
devices immediately, **re-sends all unfinished commands when a device says `hello`**, and
retries `sent` commands that weren't acked within 60 s. Each resend is a new envelope (new seq,
fresh expiry); the agent de-duplicates by `command_id` (it remembers the last 1000). Commands
have a business expiry (default 30 days) so a lock reaches a device that reappears weeks later.

### 9.4 Web UI pages
Login · Devices (filter by status/online/BitLocker) · Device detail (tabs: overview, hardware,
software, users, network, BitLocker + recovery keys, commands, events) · Pending enrollments ·
Enrollment tokens (download agent config) · Users · Audit log · Settings (broker, public
endpoint status). Language switch EN / 中文 in the header (cookie, per-user default).

## 10. Testing strategy

| Level | Where | What |
|-------|-------|------|
| Unit | Linux CI | envelope seal/open, replay rules, policy logic, server services |
| Cross-language | Linux CI | Go writes vectors → Python verifies, Python writes → Go verifies |
| End-to-end | Linux + TLS Mosquitto in Docker (`make e2e`) | real server + Linux build of agent (simulated Windows APIs): enroll → approve → inventory → escrow → commands; a broker spy asserts no identity/secret leaks on the wire |
| Windows VM (dockur) | dedicated `eam-winvm` (Windows 11 LTSC in QEMU/KVM, `make winvm-test`) | real `eam-agent.exe` as a service over TLS: install, WMI/registry inventory, commands, crash→restart, DPAPI state + ACL, uninstall. TPM/BitLocker availability depends on the VM |
| Windows VM (vTPM) | Hyper-V/VMware + Windows 11 Enterprise eval | **required before any real lock/wipe use**; snapshot before each destructive test |

Every destructive action supports `dry_run: true` (agent reports exactly what it would do and
whether preconditions pass) and is refused when its capability is missing (e.g. no TPM, Home
edition without BitLocker management).
