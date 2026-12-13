# EAM — Wire Protocol v2

Product and shared protocol identity strings are maintained in `shared/identity.json`;
`make identity` generates the Go and Python constants. `make vectors` regenerates
the cross-language fixtures after an identity change. This pre-deployment rename
changes cryptographic contexts and topics: older identities, encrypted data and
clients are not compatible. It is not a migration procedure for an existing fleet.

Normative spec shared by `agent/internal/protocol` (Go) and `server/eam_server/protocol.py`
(Python). Cross-language test vectors: `testdata/vectors/` (byte-identical for uncompressed
envelopes, tags checked from both sides).

v2 (2026-11-19) replaces the pre-release v1: **the broker never sees a device identity**.
Devices are addressed by rotating opaque tags, enrollment is anonymous on the wire, and every
ciphertext is padded to fixed buckets.

## 1. Transport

- MQTT 5 (agent) / MQTT 3.1.1 (server), **TLS only** (`mqtts://`, port 8883), QoS 1, no retained messages.
- Prototype broker: `mqtts://broker.emqx.io:8883` (public CA). Test/dev brokers use a private CA:
  the server trusts `EAM_BROKER_CA`, agents get the PEM in their config (`broker_ca`).
- Client ids: agent `eam-<tag>` (rotates daily, never the device id), server `eam-srv-<tenant>`.
- Max envelope: 1 MiB. Max decompressed plaintext: 8 MiB.

### 1.1 Private broker sign-in (optional)

With `"broker_auth": "eam-hmac"` in the agent config the CONNECT carries username = the current tag and
password = base64url(HMAC-SHA256(link key, `"eam/mqtt/v1|" + tag`)[:24]) (unpadded). The broker
(EMQX) asks the server (`POST /mqtt/auth {username, password, clientid}` → `{result, is_superuser}`,
`POST /mqtt/acl {username, topic, action}` → `{result}`, header `x-eam-broker-secret`). Payloads are
unchanged.

## 2. Topics

`<p>` = `eam/<tenant>`, `tenant` = 32 random hex chars from `eam-server init`.

| Topic | Publisher | Purpose |
|-------|-----------|---------|
| `<p>/enroll` | agent | enrollment requests (`t = enroll`), anonymous |
| `<p>/t/<tag>/up` | agent | all other agent → server messages |
| `<p>/t/<tag>/down` | server | all server → agent messages |
| `<p>/t/<tag>/lwt` | broker (agent's MQTT will) | agent went offline (`t = lwt`) |

Server subscribes to `<p>/enroll`, `<p>/t/+/up`, `<p>/t/+/lwt`. An agent subscribes to `down`
for the tags of epochs `e-1, e, e+1` (clock-skew tolerance).

## 3. Identities, link key and tags

- Each party has an **Ed25519** signing key pair and an **X25519** box key pair.
- `device_id = lower(base32_nopad(sha256(device_sign_pub)[0:15]))` — 24 chars. Used only inside
  ciphertexts and in the server database; it never appears on the wire.
- `link = HMAC-SHA256(key = crypto_box_beforenm(peer_box_pub, own_box_priv), msg = "eam/link/v2")`
  — identical on device and server, unknown to anyone else.
- `epoch = floor(unix_time / 86400)` (UTC days; agents use server-corrected time).
- `tag(e) = lower(base32_nopad(HMAC-SHA256(link, "topic|" + decimal(e))[0:15]))` — 24 chars.
- The server indexes tags of epochs `[e-30, e+30]` for every known device (tag → device, epoch), so a
  device whose clock is days off is still recognised. Replies go to the epoch the device last used
  (from its tag, or `ts` of its enrollment); the agent corrects its clock from that reply and then
  rotates to the server epoch by itself.
- At an epoch change the agent reconnects (normal DISCONNECT, no will) with the new client id,
  will topic and subscriptions.

## 4. Envelope

UTF-8 JSON object. Binary fields are standard base64 **with padding** (RFC 4648 §4).

| Field | Type | Meaning |
|-------|------|---------|
| `v` | int | protocol version, `2` |
| `t` | string | `msg`, `enroll` or `lwt` |
| `src` | string | `server`, the sender's current **tag**, or `""` for `enroll` |
| `dst` | string | `server` or the recipient's current **tag** |
| `seq` | uint64 | strictly increasing per (sender → recipient); `lwt` may reuse an old value |
| `ts` | int64 | unix seconds at sealing time (sender's estimate of server time) |
| `exp` | int64 | unix seconds after which the receiver must drop the envelope |
| `n` | b64 | 24-byte random nonce |
| `c` | b64 | `crypto_box(frame, n, recipient_box_pub, sender_box_priv)` (X25519 + XSalsa20-Poly1305) |
| `bpk` | b64 | **only `t = enroll`**: one-time (ephemeral) X25519 public key the box was sealed from |
| `sig` | b64 | Ed25519 signature (sender's long-term key) over the signing input |

`spk` is reserved and must be empty.

### 4.1 Frame (inside the box)

```
frame = flags(1 byte) || body || 0x80 || 0x00 * k
flags bit0 = body is zlib (RFC 1950) compressed (only when plaintext > 512 bytes and it helps)
len(frame) = smallest multiple of 1024 (or of 65536 at ≥ 64 KiB) that is > 1 + len(body)
```

Compression and padding sit **inside** the ciphertext, so observers can't tell a heartbeat from a
wipe command by size or flags. Ciphertext length = `len(frame) + 16`.

### 4.2 Signing input

The following strings joined with `\n` (0x0A), no trailing newline:

```
eam/v2
<t>
<src>
<dst>
<seq decimal>
<ts decimal>
<exp decimal>
<n base64>
<c base64>
<spk base64 or empty>
<bpk base64 or empty>
```

### 4.3 Enrollment (anonymous)

The agent seals the `enroll.request` with a fresh ephemeral X25519 key (`bpk`), `src = ""`, and
puts its long-term `sign_pub` and `box_pub` **inside** the body. The server opens the box with
`bpk`, reads the keys, verifies `sig` with `sign_pub`, and derives `device_id` and the link key.
Only the server learns who is enrolling. The reply (`enroll.status`) goes to the device's tag topic.

### 4.4 Receiver processing

1. Size ≤ 1 MiB, valid JSON, `v == 2`, `t` known.
2. Addressing:
   - server, `msg`/`lwt`: the topic tag must equal `src` and resolve to a known device (tag index);
   - agent: `src == "server"` and `dst` is one of its tags for `e-1, e, e+1`.
3. Verify `sig` (enroll: after opening, with the `sign_pub` from the body).
4. Replay: drop if `seq <= last_seq[sender]` (skip for `lwt`).
5. Open the box, unpad, inflate.
6. Expiry:
   - **agent**: drop if `exp < now - 120 s` (`now` = local time + offset learned from verified
     server messages). An expired but signed, fresh-seq `server.heartbeat` is accepted only to
     resynchronise the clock; the first server message ever is accepted to learn the offset.
   - **server**: `seq` is the replay guard (device clocks can't be trusted); envelopes more than
     1 day past `exp` are dropped; skew is shown in the UI.
   - **`lwt`**: no seq/expiry check; applied only if `ts >= last_hello_ts - 60`.
7. Persist `last_seq[sender] = seq`, dispatch on `kind`.

Agents disconnect with MQTT 5 reason code `0x04` (*disconnect with will*) on service stop or
shutdown, so the server marks them offline immediately; tag rotation uses a normal disconnect.

## 5. Plaintext

```json
{"kind": "<kind>", "id": "<uuid4>", "body": { ... }}
```

## 6. Message kinds

### Agent → server

| kind | body |
|------|------|
| `enroll.request` | `{sign_pub, box_pub, token, hostname, serial, manufacturer, model, os, agent_version}` |
| `hello` | `{agent_version, boot_time, capabilities{bitlocker,tpm,mdm_wipe,edition,is_container,platform}, dry_run_only, offline_secs}` |
| `heartbeat` | `{uptime_s, console_user, public_ip}` |
| `inventory` | `{collected_at, hardware, os, bitlocker[], tpm, users, software[], network, location, capabilities, errors[]}` |
| `escrow` | `{volumes: [{mount, protector_id, recovery_password}]}` |
| `cmd.ack` | `{command_id, state: "received"}` |
| `cmd.result` | `{command_id, ok, dry_run, output, error, data{}}` |
| `event` | `{level, code, message}` — codes: `offline_lock`, `agent.updated`, `agent.update_failed`, `uninstalled`, `update.rollback`, `tamper.*` |
| *(will)* `offline` | `{}` |

### Server → agent

| kind | body |
|------|------|
| `enroll.status` | `{status: "pending" \| "approved" \| "rejected", message}` |
| `policy` | `{heartbeat_s, inventory_s, offline_lock_days, location_windows, offline_lock_minutes?, silent_days, uninstall_hash?}` — `uninstall_hash` = hex SHA-256(`"eam/uninstall/v1|" + device_id + "|" + CODE`), per device, kept by the agent when a later policy omits it |
| `server.heartbeat` | `{server_time, endpoint: {url, cert_sha256} \| null}` |
| `server.rotate` | `{gen, sign_pub, box_pub}` — new server key generation, sealed/signed with the one the device trusts; the agent switches link key + tags and rejects the old key afterwards |
| `escrow.ack` | `{protector_ids: [...]}` |
| `cmd` | `{command_id, action, params{}, dry_run, expires_at}` |

### Command actions

| action | phase | role | params |
|--------|-------|------|--------|
| `ping`, `inventory.refresh`, `escrow.refresh` | 1 | operator | — |
| `message.show` | 2 | operator | `{title, text}` |
| `lock.os` / `lock.recovery` / `unlock` | 2 | operator | `{notice, reboot}` |
| `power.shutdown` / `power.reboot` | 2 | operator | — |
| `bitlocker.enable` / `bitlocker.rotate` | 2 | admin | `{mount, method, used_space_only}` |
| `cancel` | 3 | operator | `{command_id}` — stops a running command (context cancelled, script process tree killed) or skips a queued one |
| `fs.list` | 3 | admin | `{path ("" = drives), offset}` → `data{path, parent, entries[{name, path, dir, size, mtime, hidden, system, link}], total, offset, more}` (500 per page) |
| `file.push` | 3 | admin | `{transfer_id, token, sha256, size, name, dest, overwrite}` |
| `agent.update` | 3 | admin | `{transfer_id, token, sha256, size, version}` |
| `script.run` | 3 | admin | `{shell: powershell\|cmd, script (≤ 64 KB), timeout_s}` → `data{exit_code, stdout (≤ 64 KB), stderr (≤ 32 KB), …}` |
| `fs.rescue` | 3 | admin | `{paths[], target: filekiwi\|server, max_bytes, transfer_id?, token?, api?}` → `data{files, bytes, zip_bytes, sha256, password, link?, free_download_hours?, skipped[]}` |
| `wipe.crypto` | 3 | admin | `{confirm, reboot}` → `data{erased[], not_eligible[]}` |
| `wipe.mdm` | 3 | admin | `{confirm, protected}` |
| `wipe.selective` | 3 | admin | `{confirm, paths[] (* = one level), overwrite}` → `data{plan[], deleted, failed, errors[]}` |

Real (non-dry-run) wipes require `params.confirm == device_id` (inside the ciphertext); the server
only sets it after the admin typed the device's host name. `token` is added by the server when it
seals the command (HMAC of the transfer id with the KEK, never stored). The server moves
`password`/`link` of an `fs.rescue` result into a sealed row before storing the result.

Execution: `ping`, `fs.list`, `cancel`, `inventory.refresh`, `escrow.refresh` run immediately and
concurrently; every other action runs in one sequential queue (arrival order).

### File endpoint (HTTPS, phase 3)

The only inbound port of the server. TLS with a self-signed certificate; agents accept exactly the
certificate whose SHA-256 (of the DER) came in `server.heartbeat.endpoint.cert_sha256`.

| Request | Meaning |
|---------|---------|
| `GET /v1/ping` | reachability check (dry runs) |
| `GET /v1/transfer/{id}` + `Authorization: Bearer <token>` | download (file.push, agent.update); `X-EAM-SHA256` header; agent re-verifies |
| `PUT /v1/transfer/{id}` + bearer + `X-EAM-SHA256` + `Content-Length` | upload (rescue to the server) |

Transfers are per device and command, limited in uses (5 down / 10 up) and lifetime (30 days);
anything invalid is a plain 404. The token is in a header, never in the URL (no secrets in logs).

## 7. What a broker observer can still learn

| Visible | Mitigation / note |
|---------|-------------------|
| Tenant prefix (one deployment) | random 128-bit id |
| A device's tag for one day (linkable within the day, not across days) | daily rotation |
| Timing and approximate count of messages | heartbeats are periodic anyway |
| Size bucket (1 KiB steps; inventory is larger) | padding |
| Client IP addresses (the broker sees TCP peers) | use a private broker / VPN if this matters |

## 8. Timing defaults

| Value | Default |
|-------|---------|
| Agent heartbeat / server heartbeat | 300 s |
| Device offline | 3 × heartbeat without a message, or will |
| Envelope lifetime (`exp - ts`) | 600 s (msg), 3600 s (cmd) |
| Command business expiry | 30 days |
| Command resend if not acked | 60 s while online; always on `hello` |
| Tag epoch | 1 UTC day; server window `[e-30, e+30]` |
