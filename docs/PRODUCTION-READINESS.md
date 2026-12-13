# EAM — Production readiness design

Status: implementation specification with explicit release gates, not a production acceptance report.
Baseline: `faf7756`; Windows 10/11, fewer than 500 managed devices, single organisation.
The production-readiness target is approved. Deployment choices and service targets below are not yet approved.

## 1. Scope and evidence

Keep the existing agent/server architecture. This work improves server reliability, recovery and accountable operation.
It does not add remote execution, collection, erasure, anti-removal or autonomous endpoint workflows.
No cross-platform agent, multi-tenant service or directory-service integration is introduced.

| Existing capability | Evidence boundary |
| --- | --- |
| EAM shared identity and protocol vectors | Generated identity checks and cross-language tests |
| GitHub CI | Go/Python tests, static checks, Windows cross-build, Compose and server image build |
| Encrypted backup and restore | Existing unit tests; not a complete disaster-recovery exercise |
| Alerts | Optional ntfy delivery; current implementation is a single background POST |
| Database schema evolution | M1 local implementation: explicit versions/offline migrations; pending exact-commit CI |
| Windows installation and device functions | Historical VM reports predate the rename; fresh acceptance is still required |

The old gap report is historical: CI and shared identity are already delivered, not future work.
A test result belongs to its exact revision, platform and configuration; it cannot certify later artifacts.

## 2. Decisions and production gates

| Gate | Rule |
| --- | --- |
| Broker | Public broker remains a prototype-compatible option; private EMQX is recommended for production |
| Authentication | Do not silently reintroduce TOTP, which was previously declined |
| Code signing | Keep current options; production signing and certificate custody require an explicit decision |
| Admin access | No public exposure of the admin interface; production transport/session protection must be documented |
| Recovery | Owner must approve RPO, RTO, off-site destination and recovery-key custody |
| Privacy | Owner must approve collection notice, permitted external services and category-specific retention |
| Capacity | Measure the agreed device count and workload before promising latency or resource targets |
| Windows | Agree supported editions/builds, TPM/Secure Boot hardware and isolated test scope |

Unresolved gates block production release, not independent unit-tested reliability work.
Public MQTT confidentiality does not guarantee availability or conceal timing, volume and client network metadata.
The existing private-broker scheme is HMAC authentication plus ACLs, not per-device mTLS.

Do not infer approval for new authentication, cloud providers, certificate purchases or fleet operations from the target alone.
Any accepted exception must have an owner, rationale, review date and compensating controls.

## 3. Backup and recovery contract

### 3.1 Recovery inventory

| Item | Treatment |
| --- | --- |
| SQLCipher database | Consistent snapshot, encryption, user_version and migration history |
| Server identity generations and session secret | Include `keys.json` in the encrypted bundle |
| KEK | Follow runtime source precedence: `EAM_KEK`, otherwise the on-disk key |
| `--no-kek` | Existing CLI semantics: exclude an environment-provided KEK, not the on-disk key |
| Notification configuration | Include optional `notify.json`; restore the same channel without contacting the provider |
| File endpoint TLS material | Include optional existing certificate/key files |
| Stored blobs | Include complete files, never `.part` files; cross-resource consistency needs separate acceptance |
| Deployment environment and broker configuration | Maintain a separate protected recovery inventory; not implicitly archived |
| Backup passphrase and external KEK | Keep separately from the backup, with separately controlled access |
| Plain SQLite exports | Sensitive inspection artifacts, never a replacement for an encrypted recovery bundle |

Use one shared notification filename and one archive layout definition across producers and consumers.
Older EAM bundles without `notify.json` remain readable; absence is not silently described as restored notification settings.
This does not promise compatibility with identities from before the EAM rename.

### 3.2 Verification and recovery stages

1. Authenticate/decrypt the complete bundle before writing restored files.
2. Validate the manifest, supported format, required entries, inventory agreement and permitted regular-file layout.
3. Refuse a non-empty target by default. The explicit legacy `--force` option is not used by automated development.
4. Restore private files with owner-only permissions; do not start background services or send notifications.
5. With the intended external configuration, prove the database can be opened and representative stored data recovered.
6. Separately prove service startup, broker reachability, alert delivery and operator access in an authorised exercise.

Archive verification alone does not prove the KEK is available or the database can be used.
Per-file replacement is not a whole-directory transaction: an I/O failure may leave a partial target.
A failed target must remain offline and be discarded or inspected before a fresh empty-directory restore.

Database snapshots alone do not make concurrent files and configuration consistent.
The coordinated producer in §3.5 adds a supported capture boundary; arbitrary external writers remain outside it.
Recovery must not resume pending endpoint commands or send queued alerts during offline verification.

### 3.3 Acceptance

- Round-trip optional notification/TLS configuration, identities, database and representative blobs in temporary directories.
- Preserve active environment KEK precedence even when an obsolete local key file is present.
- Prove excluded external keys remain excluded; restore requires the separately managed original key.
- Reject damaged or incomplete bundles and non-empty targets before modifying target content.
- Verify legacy bundles without optional configuration remain readable.
- Record archive verification, database usability and live recovery exercise as different evidence levels.

### 3.4 Offline recovery verification (B2a)

`python -m eam_server backup --check-recovery FILE` performs a temporary private-directory restore.
It authenticates the archive, loads the archived identity and opens SQLCipher in read-only/query-only mode.
It checks database integrity, foreign-key consistency and exact manifest table counts.
Every non-deleted blob row must have an archived file with valid encryption, matching plaintext length and SHA-256.
Soft-deleted blobs are not required; unreferenced files are not certified as active data.

No bootstrap, schema migration, worker, notification sender or device connection runs.
The configured live data directory is not used for restoration. Success prints aggregate counts only.
Archive-contained KEKs take precedence over host environment keys; only excluded keys require the original `EAM_KEK`.
The library requires that external key as an explicit argument, rather than silently reading the environment.

Private temporary files are removed on normal completion and handled failure. A host crash or hard kill can leave remnants.
Allow scratch space for archive decompression and restored files; checking every active blob can be I/O intensive.
The check does not certify application-version compatibility, endpoint TLS usability, notification configuration semantics,
live snapshot atomicity, startup, connectivity or whole-fleet recovery. These remain separate release gates.
`--verify` keeps its archive-only meaning; backup modes are mutually exclusive to reject ambiguous invocations.

### 3.5 Coordinated snapshot capture (B2b)

Approved policy: briefly pause state writes, with a configurable 30-second default admission/capture budget.
`Settings.backup_snapshot_timeout_s` owns the default; `EAM_BACKUP_SNAPSHOT_TIMEOUT_S` overrides it.
Blank configuration delegates to Settings. Values must be finite and positive.

Supported deployment: one EAM server instance plus cooperating CLI processes on one Linux host,
using SQLCipher WAL and a local data filesystem with working POSIX `flock` and hard links.
All processes must run the coordinated version. Multi-host/shared-network data roots and direct file edits are not covered.
A separate backup destination must support private candidate files and atomic rename; remote backend semantics need acceptance.
Do not remove `.eam-maintenance.lock` or `.eam-runtime.lock` while processes using that data directory are active.

Capture order:

1. Wait for admitted file-changing operations to finish, then take the exclusive filesystem admission lease.
2. Reserve SQLite's writer with `BEGIN IMMEDIATE`; read-only WAL queries can continue.
3. Copy the database through the online backup API with deadline checkpoints; copy identities/configuration/KEK.
4. Pin immutable files referenced by active blob rows in that database snapshot using hard links in a private staging directory.
5. Release both gates before tar compression, KDF/encryption and complete offline recovery verification.
6. Publish a unique temporary candidate by atomic rename only after verification succeeds; then apply retention.

The format-1 manifest adds `snapshot_mode: coordinated-v1`. Older archives remain readable but do not gain that guarantee.
Orphans, partial uploads and soft-deleted blob files are not copied. Existing active blobs must be present and verifiable.
No slow cross-filesystem copying fallback is allowed: unsupported hard links cause this attempt to fail safely.
Output artifacts must not overwrite managed database, configuration, coordination or blob files.

| Mutation path | Coordination |
| --- | --- |
| HTTP state changes and uploads | Async shared admission; waiting does not block the event loop |
| Backup HTTP entry | Exempt from shared admission; post-backup audit runs in a worker thread |
| MQTT database transactions | Shared admission in the existing threaded session scope |
| Blob registration and housekeeping | Lease remains until SQL transaction commit/rollback/close |
| Key/TLS creation and rotation | Shared admission around the multi-file operation |
| Notification configuration | Atomic private-file replacement under shared admission |
| CLI state operations | Shared admission through bootstrap and write/audit completion; serving/capture are scoped separately |
| SQL-only writes | SQLite reservation prevents commits crossing the captured database boundary |
| Explicit restore | Exclusive admission, empty-target recheck; still requires the server to be stopped |

Acquire file admission before SQL write ownership. Low-level file writers that lack an outer lease fail immediately
rather than waiting in inverted lock order; their callers must roll back and retry the transaction.
Read-only health and SQL queries remain available; routes that audit, consume tokens or lazily create configuration are writes.
Long uploads/transactions can cause the capture attempt to time out instead of being forcibly interrupted.
Continuous writers may prevent admission; a timed-out attempt never falls back to an uncoordinated backup.

Timeout, missing files, validation failure and unsupported storage retain previous published backups.
Normal failures clean up the candidate/staging files and release leases. Process exit releases kernel leases;
a hard kill or host crash can leave private staging/candidate files for offline operator cleanup.
Hard-linked staging retains disk space after a live blob is deleted until staging is removed.
The deadline is cooperative, not a hard real-time guarantee against stalled kernel I/O.
Restore and post-capture compression/verification are not subject to the short live-capture budget.

This boundary does not repair pre-existing filesystem/database inconsistencies or make failed business transactions atomic.
It does not certify TLS usability, application-version compatibility, storage durability after power loss or fleet recovery.
Concurrency acceptance uses synthetic data, threads, isolated CLI processes and mocked HTTP transports, not live maintenance.

## 4. Database migration contract

Approved policy: existing databases are validated on startup, not implicitly upgraded or converted from plaintext.

M1 uses `PRAGMA user_version` and the `eam_schema_history` journal, separate from product/protocol versions.

The journal stores each stable migration ID, source/target version, statement checksum and application timestamp.
Its rows and the version marker become visible only when the schema transaction commits.

- Fresh installation creates the current supported schema through the same registry.
- A known prior schema upgrades only after a verified recoverable snapshot and exclusive migration ownership.
- Capture must not be invoked inside an admitted mutation or open SQL write transaction; migration orchestration must respect lock order.
- A newer unknown schema is rejected before application writes or worker startup.
- Failed migration rolls back its transaction and does not advance the recorded version.
- Non-transactional steps require an explicit recovery procedure; no silent retry of a partially applied step.
- Downgrade means restoring the matching backup and application version, not guessing reverse ALTER statements.
- Keep schema version separate from product version and shared protocol identity.

Acceptance covers fresh creation, inspected legacy schemas, repeat startup, interrupted migration and unsupported versions.
All development tests use disposable encrypted databases. Existing project/VM databases are not migration fixtures.

### 4.1 Supported baseline and immutable history

- `schema_migrations/0001_eam_baseline.json` freezes the complete c4ac0bb EAM schema (12 business tables and indexes).
- Schema v1 adds the version journal. Schema v2 (`0002_notification_outbox.json`) adds the notification queue and singleton counters.
- Fresh creation and upgrades use the same ordered registry; historical migration files are not rewritten.
- Adoption recognises the complete encrypted unversioned schema, records v1 without rebuilding business tables, then applies later steps.
- Existing v1 stores require the explicit verified-backup/offline upgrade to v2; service startup does not upgrade them.
- Missing columns/indexes, extra objects, schema drift or changed history checksums cause refusal, not guessed repairs.
- Recognition compares stored SQL declarations; hand-built equivalent variants can require compatibility review.
- Historical plaintext/partial schemas need a separately reviewed import path; M1 does not convert them in place.
- Historical DDL must not track future ORM changes. A new model change requires a new ordered migration.
- Tests pin the baseline checksum and compare the current registry's application schema with the current ORM models.

### 4.2 Offline ownership and verified backup gate

- `db-status` inspects structure/version without bootstrap, key generation, workers or migration.
- Automatic first bootstrap requires an empty data directory (apart from coordination files).
- A missing database beside existing files is a recovery-review error, not permission to create an empty replacement.
- Existing stores with missing keys are refused; pool reconnects also refuse a disappeared database.
- `backup --out` reads existing keys/data without bootstrap, so a recognised unversioned source can be preserved.
- `migrate --offline --backup FILE` requires explicit operator acknowledgement that all services/writers are stopped.
- `.eam-runtime.lock` gives serving processes, normal CLI operations and physical DBAPI connections shared ownership.
- Migration takes exclusive lifecycle ownership and fails immediately if cooperating users remain, even if idle.
- Pool disposal does not release checked-out connections; reconnecting pools must revalidate the schema.
- This lifecycle lease spans preflight, backup verification and migration; it is not the short live-snapshot gate.
- The backup must use a new filename and pass complete offline recovery verification before any upgrade DDL runs.
- Atomic non-overwriting publication requires hard-link support in that backup destination, not just in the data root.
- SQLite data-version/inode rechecks reject detected source changes during backup; direct external writers remain unsupported.
- DDL, history and version updates share one explicit transaction; no `executescript` or implicit per-step commits.
- Repeating an already-current upgrade is a no-op, without creating or overwriting a backup.
- Restore also requires exclusive lifecycle ownership, including when `--force` is used.

All old binaries and direct SQL/file tools must be stopped: a new lock cannot detect clients that do not implement it.

Offline maintenance can exceed the capture timeout. Plan its window and scratch capacity separately.

Handled pre-commit failures roll back the schema transaction; the verified pre-upgrade bundle is retained.

After process loss or commit/I/O errors, inspect version/history before retrying; do not assume an automatic rollback completed.

Tests cover transaction interruption and synthetic process termination with WAL, not hardware power-loss durability.

No migration command starts services, sends alerts or resumes endpoint commands.

## 5. Durable alert delivery contract

### 5.1 Data and transaction boundaries

N1 implements a SQLCipher-backed outbox with event identity, category, minimal subject, opaque destination reference,
status, attempts, next-attempt/lease/expiry/retention times and sanitised error codes. It is not an endpoint command queue.
Body rendering uses a fixed allowlist: category, server event time, hostname (fallback device ID) and fixed explanation.
No raw event details, public IPs, usernames, volume/path details, command output, codes or credentials are copied.
Channel secrets remain in private notification configuration, not the queue. Existing URL authentication, if configured,
also stays only in that private configuration and the ephemeral request, not queue/new audit fields or client logs.
Historical audit rows are not rewritten or retrospectively sanitised by this change.
Hostnames/IDs are still identifying data,
not anonymous data; this is structural minimisation, not a guarantee about arbitrary user-chosen device names.

For admitted business alerts, the row is inserted in the same transaction as the event; rollback removes both.
Stable IDs suppress duplicate admission while the row is retained, not forever after retention cleanup.
Disabled/unconfigured periods do not accumulate new notifications. Malformed configuration fails closed without repair.
A missing configuration pauses existing delivery; explicit server/channel changes cancel old queued destinations.
Scheduled backup failures use a separate transaction; a crash or unavailable database before commit can lose that alert.
Capacity rejection is intentional loss, not a promise of atomic eventual delivery: see the limits below.

### 5.2 Worker and delivery semantics

`pending → leased → delivered`; retryable failures return to `pending` with a bounded schedule.
Exhausted/permanent failures become `failed`; expired events become `expired`.
A crashed worker's expired lease becomes eligible again only within expiry and attempt limits.
A lease consumes an attempt even if the process crashes before HTTP; stale completions cannot overwrite newer leases.
Shutdown starts no further worker iterations and drains the current claim/send/finalise unit before returning.

- Delivery is at-least-once where retry remains possible, not exactly-once.
- Stable event IDs deduplicate enqueueing; a provider may still receive a duplicate after an ambiguous response.
- Timeouts, retry limits, backoff, lease duration and retention are centrally defined, not copied across workers/tests.
- Respect bounded provider retry guidance; avoid hot loops and unlimited threads or queue growth.
- Disablement pauses delivery. Destination/channel rotation must not redirect old messages silently.
- Approved rotation rule: cancel old pending/retry tasks, preserve cancellation state, never redirect them to a new destination.
- A committed lease is the attempt-start boundary; an already-started attempt can still finish after disablement/rotation/expiry.
- Configuration replacement and lease admission share `.eam-notify.lock`; reserve SQLite before that lock, never the reverse.
- No network I/O holds the snapshot gate, configuration lock or SQL writer. Config JSON and audit SQL are not one atomic commit.
- Rotation is rechecked by the worker even if a process exits between configuration replacement and its audit transaction.
- Record provider acceptance separately from human acknowledgement; an HTTP success is not proof of reading.
- A delivery failure must not recursively generate an unlimited stream of notifications through the same failed channel.

One-time authentication/confirmation codes are a separate expiry-sensitive flow.
Do not put them into the general delayed alert queue or accidentally send stale codes after an outage.

### 5.3 Approved limits and operational scope

Defaults live only in `notification_policy.NotificationPolicy`; environment/Compose blanks delegate to it.

| Parameter | Default | Semantics |
| --- | --- | --- |
| `EAM_NOTIFY_TTL_SECONDS` | 86400 | Pinned at event admission; no extension on pause/restart |
| `EAM_NOTIFY_MAX_ATTEMPTS` | 12 | Includes first attempt; pinned at admission |
| `EAM_NOTIFY_RETRY_INITIAL_SECONDS` | 60 | Exponential backoff with equal jitter |
| `EAM_NOTIFY_RETRY_MAX_SECONDS` | 3600 | Normal backoff cap, not permission to shorten provider Retry-After |
| `EAM_NOTIFY_RETENTION_SECONDS` | 604800 | Pinned on becoming terminal; cleanup also requires event expiry |
| `EAM_NOTIFY_MAX_RECORDS` | 10000 | All outbox rows, including retained terminal records |

Retry temporary transport failures and HTTP 408/429/5xx. Permanent requests/TLS verification failures stop.
Respect valid Retry-After dates/delays, including beyond the normal cap; expiry still stops further attempts.
A task can exhaust attempts before its validity period ends. None of these limits guarantees delivery or fleet performance.
The worker has one active lease per root, a total HTTP deadline, bounded polling and batched cleanup.

Full queues discard new notifications without later reconstruction/replay. Business transactions and old rows are preserved.
A fixed-size singleton counts overflow admissions, not necessarily distinct lost events; its integer counter saturates safely.
No recursive overflow notification is sent through the same failed/full channel. The counter survives row cleanup.
Lowering capacity does not evict existing data. Only expired terminal rows past their retention become eligible for deletion.
After downtime, expiry/cancellation is recorded during reconciliation; terminal retention starts at that transition.
This does not delete business events/audits/keys/backups, compact SQLite/WAL files or control provider/backup retention.

`alerts-status` is local, read-only aggregate diagnostics: no bootstrap, config creation, worker or network startup.
No new web UI or unauthenticated detailed health data is introduced; broader readiness/health integration remains O1.
The supported deployment remains one server on a local POSIX filesystem with cooperating CLI processes.
Do not remove any coordination lock file while processes run; old binaries/direct edits bypass these protocols.

Restoring/checking/migrating a backup never starts delivery. A later authorised server start can resume enabled,
unexpired restored tasks. Provider acceptance after the snapshot may then be repeated: there is no exactly-once guarantee.
Inspect configuration/status before resuming; no real restore, notification or production deployment was exercised here.

### 5.4 Acceptance

Use synthetic stores, mock providers and loopback capture only, never a public notification service.
Cover transaction rollback, capacity races, stale leases/reopen, expiry after lock admission, rotation away and back,
retention/expiry intersection, restart recovery, shutdown drain, transport classification and Retry-After.
Verify migration from v1 with a pre-upgrade recovery bundle, backup preservation of queue state and no offline sends.
Check that HTTP wire logs (including provider headers), status and exceptions omit channels, credentials and device content.
Local tests do not establish production provider quotas, disk headroom, throughput, human acknowledgement or power-loss durability.

## 6. Health, capacity and privacy

Health distinguishes liveness from readiness and from degraded external dependencies.
Recommended signals: database accessibility/schema version, backup age/verification status,
outbox backlog/oldest age/failures, disk headroom and worker heartbeat.
Expose only minimal unauthenticated health information; detailed status is access-controlled and audited where appropriate.

Capacity tests use synthetic records and mocked transports, with fixed seeds and the tested revision recorded.
Do not convert an encrypted-database microbenchmark into a fleet latency guarantee.
Agree workloads and numerical targets before accepting results; do not introduce guessed production defaults.

Keep recovery keys and audit records out of routine housekeeping. Retention changes must name the affected category.
Do not turn on new deletion schedules or unencrypted exports by default.
Audit evidence should include actor, purpose, time, target and result without copying secrets into details.
Asset owners, departments, groups and extended lifecycle workflows remain optional requirements, not silently added scope.

## 7. Release and acceptance

- Keep runtime parameters in existing configuration sources; generate genuinely shared cross-language definitions.
- Resolve current duplicated version declarations before adding release automation; do not introduce a third default.
- Record change summary, migration/recovery instructions, test revision and artifact checksums for each release candidate.
- A manual pilot/health review precedes broader adoption. This iteration adds no automatic agent rollout scheduler.
- CI must test generated-file consistency, unit tests, static checks, supported builds and packaging configuration.
- Authenticode, MSI installation and physical TPM/Secure Boot acceptance require dedicated authorised environments.
- Test certificates and historical VM results do not satisfy production signing or current Windows acceptance.
- Do not deploy, publish a release, push to endpoints or modify live databases merely because CI is green.

## 8. Development sequence and stop conditions

| Batch | Dependency | Deliverable |
| --- | --- | --- |
| D1 | Approved production target | This specification and corrected cross-references |
| B1 | D1 | Backup inventory, KEK precedence and restore preflight with synthetic-data regression tests |
| B2a | B1 | Offline temporary restore: read-only database and active-blob verification |
| B2b | B2a | Coordinated database, blob, identity and configuration snapshots |
| M1 | B2a and B2b | Versioned schema and migration failure handling |
| N1 | M1 and delivery policy confirmation | Durable notification outbox |
| O1 | B2a, B2b, M1, N1 and agreed service targets | Health/retention/acceptance documentation and tests |

Each batch is independently reviewed and verified. Do not call later rows implemented because their design is written.
UI work first offers an optional UX review; delegation is not implied by automatic development.
Stop on a failing acceptance test, an unresolved product decision, unexpected local changes or missing authorisation.
Commit/push and remote CI need explicit authorisation; production release and real-device tests are separate gates.
