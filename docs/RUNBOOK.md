# EAM — Runbook / 操作手册

Practical procedures for the helpdesk and the admin. English first, 简体中文在后。

---

## 1. A device is lost or stolen (helpdesk)

In the console, open the device (search by hostname, user or serial).

1. **Mark it lost** — *Mark as lost* on the device page. It turns red in the list; the agent will
   also auto-lock if it stays offline past the policy limit.
2. **(Optional) Rescue files first** — *Data & erase → Rescued files* (or the *Files* tab to pick
   folders). The device packs them into a password ZIP and uploads to file.kiwi or this server.
   *Show link & password* to download them. Do this **before** a crypto-erase — erase is final.
3. **Lock it** — the **Lost mode…** button runs, in order: sign everyone out + disable the local
   accounts, then force the BitLocker recovery screen and reboot. Tick *dry-run* first to preview.
   The thief now needs the 48-digit recovery key, which only you have.
4. **Or erase it** — *Data & erase* tab (admin only, type the hostname to confirm; if one-time codes
   are on, also enter the code sent to your alerts):
   - **Crypto-erase** — seconds; the disk stays encrypted with a key nobody has. Needs BitLocker on.
     The server then destroys its copy of the recovery keys — **unrecoverable**, rescue first.
   - **Factory reset (MDM)** — Windows wipes and reinstalls itself (30–90 min).
   - **Selective wipe** — delete chosen folders only; the device stays usable.

## 2. Recover a device (owner found it / wrong alarm)

If it only had **Lost mode / OS lock** (not erased):

1. On the device page, **Mark as found** and send **Unlock**. When the device next connects it
   re-enables the accounts, restores the login notice, re-adds the TPM protector and rotates the
   recovery key automatically.

If the device is **stuck at the blue BitLocker recovery screen**:

1. Device page → **BitLocker** tab → find the volume's recovery key → **Reveal** (this is audited).
2. Read the 48 digits to the user; they type them on the recovery screen and press Enter.
   The screen **powers the PC off after ~1 minute idle** — if it does, power it on and read again.
3. Windows boots. The agent comes online; send **Unlock** so it restores TPM boot and rotates the
   now-disclosed key (the old one is marked *superseded*).

## 3. Removing the agent from a PC

The agent is tamper-protected: a local admin cannot stop or delete it. To remove it legitimately:

1. Device page → **Overview → Uninstall code → Reveal** (audited).
2. On the PC, as administrator: `eam-agent.exe uninstall --code XXXX-XXXX-XXXX-XXXX`
   (or `msiexec /x eam-agent-<version>.msi UNINSTALLCODE=XXXX-XXXX-XXXX-XXXX`).

---

## 4. Deploy checklist (admin)

This checklist includes historical prototype choices, not blanket production approval.
See [production release gates](PRODUCTION-READINESS.md#2-decisions-and-production-gates).
Public broker and unsigned-package exceptions require an explicit production decision.
Silent installation is not a publisher-trust or integrity check.

**Server (office machine, Docker):**
- [ ] `cp .env.example .env`; set `EAM_ADMIN_PASSWORD`, `EAM_LAN_BIND=<server LAN IP>`, `TZ`.
- [ ] `mkdir -p data backups && docker compose up -d --build`. Admin UI on `<LAN IP>:8080` — **never
      port-forward it**.
- [ ] **Back up now and keep it safe:** set `EAM_BACKUP_PASSPHRASE` (long) and `EAM_BACKUP_DIR=/backups`
      on a volume you copy off-site; keep the passphrase **separately**, with independent access controls. Settings → Backups → *Back
      up now* once to confirm. Losing `data/` = losing every recovery key and the whole fleet.
- [ ] **File endpoint** (for push / agent updates / rescue-to-server): forward a public port on the
      router to `8443`; Settings → *Public file endpoint* → set the public port (and DDNS name).
      The console warns if you are behind CGNAT. (Rescue to file.kiwi needs no port.)
- [ ] **Broker:** leave it on the **public broker** (the default — nothing to run or forward). Every
      message is end-to-end encrypted and signed and topics are rotating opaque tags, so the broker only
      sees encrypted payloads, but can still observe tag timing, traffic volume and client IP addresses. *If you ever run your own, you can switch to the private EMQX
      (`docker compose --profile private-broker`, see README) and forward `8883` — not required.*
- [ ] Set the **policy** (Settings): heartbeat, inventory interval, offline auto-lock days,
      silent-after days; optionally *Windows Location* and *require a one-time code for wipes*.
- [ ] Turn on **Alerts** (Settings) and subscribe on your phone; send a test.
- [ ] (Optional) **Storage retention** (Settings → Storage & cleanup): the server already clears expired
      tokens and stray files daily. Set *Delete rescues after N days* only if you want rescued-file zips
      auto-deleted once retrieved (default: kept forever). *Clean up now* runs the sweep on demand.

**Agent (per PC):**
- [ ] Enrollment tokens → create → download `eam-agent.json` (keep *Tamper protection* on).
- [ ] Build the MSI on the build host: `make package VERSION=...`. **Signing is optional.** With no
      code-signing certificate the MSI is *unsigned* — fine for machines you deploy to yourself, because
      the silent admin install below never shows a SmartScreen prompt. Integrity does not rely on it:
      the agent is a user-mode service (Windows does not block unsigned ones), and auto-updates are
      verified over the signed MQTT protocol, not by Authenticode.
- [ ] Install **as administrator, silently** — this is the path that avoids any "unknown publisher"
      warning: `msiexec /i eam-agent-<version>.msi CONFIG=C:\path\eam-agent.json /qn` (push via
      GPO / Intune / your RMM). An *interactive* double-click of an unsigned MSI would warn the user, so
      always push it. Tamper protection stays on whether or not the build is signed.
- [ ] Console → Enrollments → **Approve**. Confirm inventory, TPM and BitLocker appear.
- [ ] *(Only if you later buy an OV/EV certificate)* add `SIGN_PFX=... SIGN_PASS_FILE=...
      SIGN_TIMESTAMP=http://timestamp.digicert.com` to `make package`; signed builds also gain
      publisher-pinned updates. Not needed for the setup above.

**Before trusting it on the real fleet:**
- [ ] On **one spare laptop** with a real TPM + Secure Boot, run a full drill: enable BitLocker,
      lock.recovery → type the key → unlock, then crypto-erase. Confirm the recovery screen shows your
      lost-device message and the escrowed key works.
- [ ] Rotate server keys once (Settings → Server identity) and confirm the device stays online.

## 5. Admin quick commands

```bash
# Backup / restore (restore into an EMPTY data dir, server stopped)
docker compose exec eam-server python -m eam_server backup  --out /backups/manual.eamb
# One-off restore job: all services stopped, restore-target must be a new empty directory.
docker compose run --rm --no-deps -v "$PWD/restore-target:/data" eam-server python -m eam_server restore --in /backups/manual.eamb
# Plain SQLite copy for inspection only (UNENCRYPTED — not a backup; guard the file)
docker compose exec eam-server python -m eam_server export-db --out /backups/inspect.db
# New server key generation (devices switch at their next hello)
docker compose exec eam-server python -m eam_server rotate-keys
# New enrollment token
docker compose exec eam-server python -m eam_server create-token --label office --out /data/agent.json
```

### Coordinated backup capture

Use one server instance and cooperating CLI processes on the same Linux/POSIX host and local filesystem.
The data/blob filesystem must support hard links and `flock`.
Do not delete `.eam-maintenance.lock`, `.eam-runtime.lock` or `.eam-notify.lock` while processes run.
`EAM_BACKUP_SNAPSHOT_TIMEOUT_S` overrides the default 30-second admission/capture budget (blank uses Settings).
Writes may wait briefly; read-only queries can continue. Long in-flight writes may make a backup attempt time out.
Compression, encryption and offline verification run after capture releases writes; only a verified candidate is published.
On timeout or failure, previous backups remain. Resolve storage/long-write conditions before trying again;
do not bypass coordination or infer success from a `.part` file. Scratch space is required for capture and verification.
Crash-left private `.eam-snapshot-*` directories and candidate files require offline inspection/cleanup, not blind deletion
while backups are running. Restore still requires the server to be stopped; its lease is not permission for live restore.

### Offline backup check (no service startup)

In the installed server Python environment, run:

```bash
python -m eam_server backup --check-recovery /path/to/snapshot.eamb
```

Supply the backup passphrase through the prompt or `EAM_BACKUP_PASSPHRASE`.
If the archive excludes its KEK, separately provide the original `EAM_KEK`; an included KEK takes precedence.
The command restores only into a private temporary directory, checks database integrity/counts and active-blob
content hashes, then cleans up on success or handled failure. It does not use the live data directory or start workers.
Allow enough private scratch space. Success is not a live recovery drill or proof of a consistent online snapshot.
`backup --verify FILE` remains the cheaper archive-only check; select only one backup mode per invocation.

### Database schema upgrades (offline)

A fresh empty data directory initialises automatically; existing databases must have a supported structure/version.
Normal startup no longer adds columns or converts plaintext databases. Missing preserved keys are not regenerated.
If the database is missing but other files remain, preserve the directory for recovery review; do not empty it blindly.

In the installed server Python environment, select the intended `EAM_DATA_DIR` and original external `EAM_KEK` if used.

```bash
# Read-only inspection; does not start workers or modify schema.
python -m eam_server db-status
# ONLY after stopping all services and other writers, including old binaries:
python -m eam_server migrate --offline --backup /backups/pre-upgrade-UNIQUE.eamb
python -m eam_server db-status
```

- Use a new backup filename in an existing private directory with sufficient capacity and hard-link support.
- Provide the passphrase through the secure prompt or managed `EAM_BACKUP_PASSPHRASE`, not a command-line argument.
- The entire recovery bundle is verified before upgrade DDL. Existing recovery artifacts are never overwritten.
- The complete c4ac0bb encrypted unversioned schema is recognised; older partial/plaintext schemas are not guessed.
- A busy ownership error means another cooperating process/connection remains; stop it, never delete the lock files.
- `--offline` is an acknowledgement, not a command that stops services or detects old/uncoordinated processes.
- After failure, keep the data offline and inspect `db-status` before retrying with a new backup filename.
- After interrupted I/O, preserve database/journal files; do not manually edit user_version or migration history.
- Downgrade requires a verified backup and matching application version, restored to an empty offline target.
- Do not run pre-governance binaries against a versioned store: those binaries cannot enforce newer-version refusal.
- Starting services and validating device connectivity are separate, explicitly authorised operations.

### Durable alert delivery

N1 requires schema v2. Existing v1 stores must use the offline upgrade above, not normal startup.
Notifications remain off by default. The policy environment variables do not enable them or change their destination.
The Settings page retains enablement/server/channel controls; no new delivery dashboard is introduced.

Use the correct `EAM_DATA_DIR` and original external KEK, if applicable, in the installed Python environment:

```bash
python -m eam_server alerts-status
```

This command prints aggregate state/overflow counts and configuration validity, without bootstrap or sending.
`delivered` means HTTP provider acceptance, not human reading. Overflow counts are rejected admissions,
not necessarily distinct lost events. Malformed configuration pauses sends without regenerating secrets.

- Validity is 24 hours from the server event record, with at most 12 attempts including the first.
- Retry transient network failures and HTTP 408/429/5xx, with about one minute initial backoff and a one-hour normal cap.
- Respect provider Retry-After even beyond that cap; expiry/attempt exhaustion can stop delivery earlier.
- Disablement pauses existing tasks but creates no new ones; expiry does not pause.
- Server/channel changes cancel old queued/retry tasks, never redirect them. In-flight attempts may still complete.
- Body content excludes IP, usernames, volumes/paths, command output and secrets; hostnames/IDs remain identifying data.
- Terminal rows are retained for seven days and until event expiry; cleanup is periodic, not an exact deletion deadline.
- The 10,000-row cap counts retained terminal rows too. A full queue loses NEW notifications without later replay,
  while business/audit operations continue. It never evicts old records early to make room.
- Cleanup does not remove business/audit records, keys or backups, reclaim SQLite/WAL disk space or erase provider copies.

See [policy variables](PRODUCTION-READINESS.md#53-approved-limits-and-operational-scope) for all `EAM_NOTIFY_*` overrides.
Blank values use the central defaults; values must be finite and positive (attempt/record counts must be integers).
Environment changes take effect on restart. Expiry/attempt limits are pinned at admission; retention at terminal transition.
Retry timing changes apply to later retries, not already recorded due times. Lowering capacity does not delete excess rows.

Restore/check/migrate commands never send alerts. Before a separately authorised restart after restore, inspect configuration
and aggregate status. Enabled, unexpired restored tasks can resume, including duplicates of requests accepted after the snapshot.
A channel change/replacement must go through the cooperating configuration path; direct file/SQL edits bypass coordination.
Synthetic tests do not certify provider quotas, production workload, storage durability or actual external delivery.

---

# 中文

## 1. 设备丢失或被盗（服务台）

在控制台按主机名 / 用户 / 序列号找到该设备。

1. **标记为丢失** —— 设备页「标记为丢失」。列表中变红；若设备长时间离线，代理还会按策略自动锁定。
2. **（可选）先抢救文件** —— 「数据与擦除 → 抢救的文件」（或「文件」页签选择文件夹）。设备打包成带密码的
   ZIP 上传到 file.kiwi 或本服务器，用「显示链接和密码」下载。务必在加密擦除**之前**做，擦除不可恢复。
3. **锁定** —— 「丢失模式…」按顺序执行：注销并禁用本地账户，然后强制进入 BitLocker 恢复界面并重启。可先勾
   选「模拟运行」预览。此后只有你持有 48 位恢复密钥。
4. **或擦除**（仅管理员，需输入主机名确认；若启用一次性验证码，还需填入告警中收到的验证码）：
   - **加密擦除** —— 数秒完成，磁盘仍以无人知晓的密钥加密（需已启用 BitLocker）。服务器随后销毁其恢复密钥
     副本，**不可恢复**，请先抢救文件。
   - **恢复出厂（MDM）** —— Windows 擦除并重装（30–90 分钟）。
   - **选择性擦除** —— 仅删除指定文件夹，设备仍可用。

## 2. 恢复设备（找回 / 误报）

仅做过**丢失模式 / OS 锁定**（未擦除）：

1. 设备页「标记为找回」并发送「解锁」。设备下次连接时自动重新启用账户、恢复登录提示、重新添加 TPM 保护器并
   轮换恢复密钥。

设备**卡在蓝色 BitLocker 恢复界面**：

1. 设备页 → 「BitLocker」页签 → 找到该卷的恢复密钥 → 「查看」（会被审计）。
2. 将 48 位密钥读给用户，在恢复界面输入并回车。界面**空闲约 1 分钟会自动关机**——若关机，重新开机再读一遍。
3. Windows 启动后代理上线，发送「解锁」以恢复 TPM 启动并轮换已泄露的密钥（旧密钥标记为「已被取代」）。

## 3. 从电脑上卸载代理

代理有防篡改保护，本地管理员无法停止或删除。合法卸载：

1. 设备页 → 「概览 → 卸载码 → 查看」（会被审计）。
2. 在电脑上以管理员运行：`eam-agent.exe uninstall --code XXXX-XXXX-XXXX-XXXX`
   （或 `msiexec /x eam-agent-<版本>.msi UNINSTALLCODE=XXXX-XXXX-XXXX-XXXX`）。

## 4. 部署清单（管理员）

本清单包含历史试点选项，不代表已获生产批准；参见[生产放行门禁](PRODUCTION-READINESS.md)。
公共 broker 和未签名安装包是否用于生产需明确决策。静默安装不等于发布者可信或完整性校验。

**服务器（办公机，Docker）：**
- [ ] `cp .env.example .env`；设置 `EAM_ADMIN_PASSWORD`、`EAM_LAN_BIND=<服务器内网 IP>`、`TZ`。
- [ ] `mkdir -p data backups && docker compose up -d --build`。管理界面在 `<内网 IP>:8080`——**切勿在路由器上转发**。
- [ ] **立即备份并妥善保存：** 设置较长的 `EAM_BACKUP_PASSPHRASE` 和 `EAM_BACKUP_DIR=/backups`（指向会复制到异地
      的卷），口令与副本分开保管并独立控制访问。设置 → 备份 → 「立即备份」确认一次。丢失 `data/` = 丢失所有恢复密钥和整个设备群。
- [ ] **文件端点**（推送 / 代理更新 / 抢救到服务器）：在路由器上把公网端口转发到 `8443`；设置 →「公网文件端点」
      填写公网端口（和 DDNS）。若处于运营商级 NAT（CGNAT）控制台会提示。（抢救到 file.kiwi 无需端口。）
- [ ] **Broker：** 保持使用**公共 broker**（默认——无需自建或转发）。所有消息都经过端到端加密与签名，主题为轮换
      的不透明标签；broker 无法直接读取加密载荷，但仍可观察标签时序、流量大小和客户端 IP。
      *若将来你自建 broker，可切换到私有 EMQX（`docker compose --profile private-broker`，见 README）并转发
      `8883`——非必需。*
- [ ] 设置**策略**：心跳、清单间隔、离线自动锁定天数、失联天数；可选「Windows 定位」和「擦除需要一次性验证码」。
- [ ] 开启**告警**并在手机上订阅，发送测试。
- [ ]（可选）**存储保留**（设置 → 存储与清理）：服务器每天自动清除过期令牌和残留文件。仅当你希望抢救文件的 ZIP
      在取回后被自动删除时，才设置「抢救记录保留天数」（默认永久保留）。「立即清理」可按需执行清理。

**代理（每台电脑）：**
- [ ] 注册令牌 → 创建 → 下载 `eam-agent.json`（保持「防篡改保护」开启）。
- [ ] 在构建机上构建 MSI：`make package VERSION=...`。**签名为可选项。** 没有代码签名证书时 MSI 为*未签名*——
      对于你自行部署的机器没有问题，因为下面的静默管理员安装不会弹出 SmartScreen 提示。完整性不依赖它：代理是
      用户态服务（Windows 不会拦截未签名的用户态服务），自动更新通过已签名的 MQTT 协议校验，而非 Authenticode。
- [ ] **以管理员身份静默安装**——这是避免「未知发布者」提示的方式：`msiexec /i eam-agent-<版本>.msi
      CONFIG=C:\path\eam-agent.json /qn`（通过 GPO / Intune / RMM 推送）。*交互式*双击未签名 MSI 会提示用户，
      因此务必推送安装。无论是否签名，防篡改保护始终开启。
- [ ] 控制台 → 注册审批 → **批准**。确认清单、TPM 和 BitLocker 已显示。
- [ ] *（仅当你将来购买 OV/EV 证书时）* 在 `make package` 中加上 `SIGN_PFX=... SIGN_PASS_FILE=...
      SIGN_TIMESTAMP=http://timestamp.digicert.com`；已签名的构建还会获得发布者绑定的更新校验。上述部署无需此项。

**在正式用于设备群之前：**
- [ ] 在**一台备用笔记本**（带真实 TPM + Secure Boot）上完整演练：启用 BitLocker、恢复锁定→输入密钥→解锁，再做
      加密擦除。确认恢复界面显示你的丢失提示、托管密钥可用。
- [ ] 轮换一次服务器密钥（设置 → 服务器身份），确认设备保持在线。

## 5. 协调快照与离线验证

协调快照支持同一 Linux/POSIX 主机上的单实例服务器与协作 CLI，要求本地文件系统支持硬链接和 `flock`。
进程运行时不要删除 `.eam-maintenance.lock`、`.eam-runtime.lock` 或 `.eam-notify.lock`。
`EAM_BACKUP_SNAPSHOT_TIMEOUT_S` 可覆盖默认 30 秒的等待/捕获预算；留空使用 Settings 中的统一默认值。
捕获时写入可能短暂等待，只读查询可继续；长事务或上传可使本次备份超时，而不是被强制中断。
压缩、加密与离线完整验证在释放写入后执行，只有通过验证的候选才替换正式备份；失败保留旧备份。
需要足够临时空间；崩溃残留的私有 `.eam-snapshot-*` 目录和候选文件应在离线核查后清理，不能在备份运行中盲删。
恢复仍需先停服务；恢复操作的互斥锁不代表允许在线恢复。

### 离线验证（不启动服务）

在已安装服务器依赖的 Python 环境执行：

```bash
python -m eam_server backup --check-recovery /path/to/snapshot.eamb
```

通过提示或 `EAM_BACKUP_PASSPHRASE` 提供备份口令。若包内不含 KEK，另行提供原始 `EAM_KEK`；包内 KEK 优先。
仅恢复到私有临时目录，核查数据库完整性、表计数和有效 blob 的内容摘要；正常结束或异常返回时清理临时文件。
不使用现有数据目录，不启动工作器，不投递告警或设备命令。应预留足够临时空间。
成功仅证明离线检查项通过，不代表在线快照原子性、整机恢复或设备连接已验收。
`backup --verify FILE` 仍只验证归档；每次调用只能选择一种备份模式。

## 6. 数据库版本与离线升级

新的空数据目录可自动初始化；已有库启动只校验结构/版本，不再自动补列或转换明文库，也不补造丢失的密钥。
若目录仍有文件但数据库缺失，应保留并核查恢复方案；不会静默创建替代库，也不要盲目清空目录。
在已安装依赖的服务器 Python 环境中，先确认 `EAM_DATA_DIR` 指向目标目录；如使用外部 KEK，提供原始 `EAM_KEK`。

```bash
python -m eam_server db-status
# 先停止全部服务和写入工具，包括旧版本程序，再显式确认离线：
python -m eam_server migrate --offline --backup /backups/pre-upgrade-UNIQUE.eamb
python -m eam_server db-status
```

- 备份目录须已存在、权限私有、空间充足并支持硬链接；每次尝试选择新的文件名。
- 口令通过安全提示或受管理的 `EAM_BACKUP_PASSPHRASE` 提供，不放在命令行参数中。
- 升级前完整验证恢复包，不覆盖已有副本；DDL、版本号与迁移记录在同一事务内提交。
- 当前识别 c4ac0bb 的完整加密未版本化结构；更旧的缺列/明文结构须单独审查，不自动猜测转换。
- 占用错误表示协作进程或连接仍活跃；应停止使用方，不能删除锁文件强行绕过。
- `--offline` 只是操作员确认，不会替你停服务，也无法发现未实现该锁协议的旧程序或外部写入工具。
- 失败后保持离线并检查版本/记录；I/O 中断后保留数据库和日志文件，不手改版本号，不盲目重试。
- 回退须用匹配版本及已验证备份恢复到空目录；不能直接用不具备版本治理的旧程序打开新版库。
- 服务启动与设备连接验证另需明确授权；上述流程不代表已完成真实迁移或整机恢复验收。

### 持久化告警投递

N1 使用数据库 v2，旧 v1 库必须走上述离线升级流程。通知仍默认关闭，策略环境变量不会启用通知或更换目的地。
在正确的服务器 Python 环境及数据目录配置下运行 `python -m eam_server alerts-status`，只查看聚合状态，不初始化或发送。

- 默认有效期24小时、最多12次尝试（含首次）；暂停/重启不续期，次数可能先耗尽。
- 暂时性网络故障及 HTTP 408/429/5xx 才重试；约1分钟起指数退避，常规上限1小时，尊重服务端等待时间。
- 关闭时暂停旧任务、不收集新任务，过期时间继续计算。轮换目的地取消旧队列、不改投；已开始的尝试仍可能完成。
- 正文只有类型、服务器记录时间、主机名或设备ID及固定说明；不含IP、用户名、卷/路径、命令输出和秘密。
- `delivered` 仅表示通知服务接受，不代表人已读；一次性确认码和手动测试不进入持久队列。
- 终态记录至少保留7天且有效期结束后，才允许定期清理；不删除业务/审计记录、密钥或备份，也不控制第三方副本。
- 默认总上限10000条，已结束但尚在保留期的记录也占额度。满时丢弃新通知、不补发，不阻断业务，也不提前挤掉旧记录。
- 溢出计数持久保存且不含正文，统计拒绝入队次数而非严格去重后的丢失事件数；清理不保证回收SQLite/WAL磁盘空间。

`EAM_NOTIFY_*` 参数及范围见[投递策略表](PRODUCTION-READINESS.md#53-approved-limits-and-operational-scope)。
留空使用统一默认值；修改环境后重启生效。有效期/次数在入队时固定，保留期限在进入终态时固定，不因重启重算。
配置损坏时停止投递，不自动重建频道；实际恢复或修改配置另需操作授权。
恢复/校验/迁移本身不发送通知。之后经授权启动服务时，已启用且未过期的恢复任务可能补发，可能重复快照之后已被接受的通知。
不要用直接文件/SQL修改绕过协作锁；这些合成测试不代表生产吞吐、外部送达、服务商额度或断电持久性验收。
