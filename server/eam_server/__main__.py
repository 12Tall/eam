"""eam-server CLI.

    python -m eam_server init                       create keys, KEK and database in $EAM_DATA_DIR
    python -m eam_server create-user NAME --role admin [--password PW]
    python -m eam_server create-token --label L [--out agent.json] [--dry-run-only]
    python -m eam_server serve [--host H] [--port P]
    python -m eam_server info                       print tenant and server public keys
    python -m eam_server backup --out FILE          encrypted backup of keys, KEK, database, blobs
    python -m eam_server backup --verify FILE       check archive integrity (passphrase: env or prompt)
    python -m eam_server backup --check-recovery FILE  offline database/blob check in a temporary directory
    python -m eam_server restore --in FILE [--force]
    python -m eam_server export-db --out FILE        plain (UNENCRYPTED) SQLite copy for inspection only
    python -m eam_server rotate-keys                new server key generation (restart the server afterwards)
    python -m eam_server alerts-status              read-only aggregate notification state, no sending/bootstrap
    python -m eam_server db-status                  read-only schema/version inspection, no bootstrap
    python -m eam_server migrate --offline --backup FILE  offline upgrade with a new verified recovery bundle
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import os
import sys
from pathlib import Path

from sqlmodel import Session, select

from . import schema
from . import services as svc
from .auth import hash_password
from .config import Settings, init_keys, load_keys
from .db import make_engine
from .models import ROLES, User
from .maintenance import LOCK_FILENAMES, MaintenanceBusy, mutation, runtime_use
from .migrate import existing_keys


def _bootstrap(settings: Settings):
    with mutation(settings.data_dir):
        return _bootstrap_state(settings)


def _bootstrap_state(settings: Settings):
    if settings.db_path.exists() or settings.db_path.is_symlink():
        created = False
        keys = existing_keys(settings)  # never regenerate identities/KEK beside an existing database
    else:
        if any(p.name not in LOCK_FILENAMES for p in settings.data_dir.iterdir()):
            raise schema.SchemaError("database missing from a nonempty data directory; preserve it for recovery review")
        created = init_keys(settings)
        keys = load_keys(settings)
    engine = make_engine(settings.db_path, keys.db_key)
    try:
        if created:
            print(f"initialised data dir {settings.data_dir} (tenant {keys.tenant})")
            print("IMPORTANT: back up keys.json and kek.key — losing them means losing control of every agent.")
        # First-start admin only AFTER schema validation (Docker convenience).
        admin_user, admin_pw = os.environ.get("EAM_ADMIN_USER"), os.environ.get("EAM_ADMIN_PASSWORD")
        if admin_user and admin_pw:
            with Session(engine) as s:
                if s.exec(select(User)).first() is None:
                    s.add(User(username=admin_user, password_hash=hash_password(admin_pw), role="admin"))
                    svc.audit(s, "system", "user.create", admin_user, {"role": "admin", "source": "env"})
                    s.commit()
                    print(f"created initial admin user {admin_user!r}")
        return keys, engine
    except BaseException:
        engine.dispose()
        raise


async def _serve(settings: Settings, keys, engine, args) -> None:
    """Admin UI (LAN only) and, in the same process, the public HTTPS file endpoint."""
    import uvicorn

    from .endpoint import create_endpoint_app
    from .web import create_app

    class _Server(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self):  # signals are handled once, below
            yield

    ui = _Server(uvicorn.Config(create_app(settings, keys, engine), host=args.host or settings.http_host,
                                port=args.port or settings.http_port, log_level=args.log_level, proxy_headers=False))
    servers = [ui]
    if settings.endpoint_enabled:
        servers.append(_Server(uvicorn.Config(
            create_endpoint_app(settings, keys, engine), host=settings.endpoint_bind, port=settings.endpoint_port,
            ssl_certfile=str(settings.endpoint_cert_path), ssl_keyfile=str(settings.endpoint_key_path),
            log_level=args.log_level, access_log=False, proxy_headers=False, server_header=False, date_header=False,
            timeout_keep_alive=30)))
    loop = asyncio.get_running_loop()
    import signal
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: [setattr(x, "should_exit", True) for x in servers])
    await asyncio.gather(*(x.serve() for x in servers))


def _passphrase(confirm: bool) -> str:
    pw = os.environ.get("EAM_BACKUP_PASSPHRASE")
    if pw:
        return pw
    pw = getpass.getpass("backup passphrase: ")
    if confirm and getpass.getpass("repeat passphrase: ") != pw:
        raise SystemExit("passphrases differ")
    return pw


def _backup_cli(settings: Settings, args, keys) -> int:
    from . import backup
    try:
        if args.cmd == "restore":
            m = backup.restore(settings, args.src, _passphrase(False), force=args.force)
            print(f"restored backup of {m['created_at']} into {settings.data_dir} ({len(m['files'])} files)")
            if "kek.key" not in m["files"]:
                print("note: the backup has no KEK - set EAM_KEK to the original value before starting the server")
            return 0
        if args.check_recovery:
            report = backup.check_recovery(args.check_recovery, _passphrase(False),
                                           external_kek=os.environ.get("EAM_KEK"))
            print(json.dumps(report, indent=2))
            return 0
        if args.verify:
            m = backup.verify(args.verify, _passphrase(False))
            print(json.dumps({k: m[k] for k in ("created_at", "tables")}, indent=2))
            print(f"ok: {len(m['files'])} files")
            return 0
        if not args.out:
            print("--out FILE or --verify FILE required", file=sys.stderr)
            return 2
        m = backup.create(settings, keys.db_key, args.out, _passphrase(True), include_kek=not args.no_kek)
        print(f"backup written to {args.out}: {len(m['files'])} files, tables {m['tables']}")
        if m.get("warning"):
            print("WARNING:", m["warning"])
        return 0
    except backup.BackupError as e:
        print("error:", e, file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (schema.SchemaError, MaintenanceBusy) as e:
        print("error:", e, file=sys.stderr)
        return 1


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="eam-server")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("info")
    sub.add_parser("db-status")
    sub.add_parser("alerts-status")
    mg = sub.add_parser("migrate")
    mg.add_argument("--offline", action="store_true", required=True,
                    help="confirm all services and other writers, including older binaries, have been stopped")
    mg.add_argument("--backup", type=Path, required=True, help="new recovery bundle; existing files are never overwritten")
    cu = sub.add_parser("create-user")
    cu.add_argument("username")
    cu.add_argument("--role", choices=ROLES, default="admin")
    cu.add_argument("--password")
    ct = sub.add_parser("create-token")
    ct.add_argument("--label", default="cli")
    ct.add_argument("--expires-days", type=int, default=30)
    ct.add_argument("--max-uses", type=int, default=0)
    ct.add_argument("--dry-run-only", action="store_true")
    ct.add_argument("--no-tamper-protection", action="store_true", help="agent can be stopped/removed by local admins")
    ct.add_argument("--out")
    bk = sub.add_parser("backup")
    backup_mode = bk.add_mutually_exclusive_group(required=True)
    backup_mode.add_argument("--out")
    backup_mode.add_argument("--verify")
    backup_mode.add_argument("--check-recovery", help="verify database and active blobs offline; no service startup")
    bk.add_argument("--no-kek", action="store_true", help="do not include an EAM_KEK from the environment")
    ed = sub.add_parser("export-db")
    ed.add_argument("--out", required=True)
    sub.add_parser("rotate-keys")
    rs = sub.add_parser("restore")
    rs.add_argument("--in", dest="src", required=True)
    rs.add_argument("--force", action="store_true")
    sv = sub.add_parser("serve")
    sv.add_argument("--host")
    sv.add_argument("--port", type=int)
    sv.add_argument("--log-level", default=os.environ.get("EAM_LOG_LEVEL", "info"))
    args = ap.parse_args(argv)

    os.umask(0o077)  # database and keys hold secrets: owner-only files
    settings = Settings()
    if args.cmd in ("restore", "backup") and (args.cmd == "restore" or args.verify or args.check_recovery):
        return _backup_cli(settings, args, None)
    if args.cmd == "db-status":
        from .migrate import status
        print(json.dumps(status(settings), indent=2))
        return 0
    if args.cmd == "alerts-status":
        from .outbox import inspect_status
        print(json.dumps(inspect_status(settings), indent=2))
        return 0
    if args.cmd == "migrate":
        from .backup import BackupError
        from .migrate import upgrade
        try:
            print(json.dumps(upgrade(settings, args.backup, _passphrase(True)), indent=2))
            return 0
        except BackupError as e:
            print("error:", e, file=sys.stderr)
            return 1
    # Lifecycle ownership is distinct from the short snapshot gate. An idle server
    # must still prevent offline migration. Backup must not bootstrap/upgrade a source.
    with runtime_use(settings.data_dir):
        if args.cmd == "backup":
            return _backup_cli(settings, args, existing_keys(settings))
        if args.cmd == "serve":
            return _run(settings, args)
        with mutation(settings.data_dir):
            return _run(settings, args)


def _run(settings: Settings, args) -> int:
    keys, engine = _bootstrap(settings)
    try:
        return _run_command(settings, args, keys, engine)
    finally:
        engine.dispose()  # release idle pooled-connection lifecycle leases before returning


def _run_command(settings: Settings, args, keys, engine) -> int:
    if args.cmd == "export-db":
        from . import backup
        try:
            counts = backup.export_plain_db(settings, keys.db_key, Path(args.out))
        except backup.BackupError as e:
            print("error:", e, file=sys.stderr)
            return 1
        print(f"plain SQLite database written to {args.out}: tables {counts}")
        print("WARNING: this file is UNENCRYPTED (inventory, audit, geolocation, recovery-key ciphertext).")
        print("Guard it. It is NOT a disaster-recovery backup - use 'backup' for that.")
        return 0

    if args.cmd == "init":
        return 0
    if args.cmd == "rotate-keys":
        from .config import rotate_keys
        with mutation(settings.data_dir):
            gen = rotate_keys(settings)
            with Session(engine) as s:
                svc.audit(s, "cli", "server.rotate_keys", str(gen))
                s.commit()
        print(f"server key generation {gen} created. Restart the server; devices switch at their next hello.")
        print("IMPORTANT: back up keys.json again (python -m eam_server backup).")
        return 0
    if args.cmd == "info":
        print(json.dumps({"tenant": keys.tenant, "server_sign_pub": keys.sign_pub_b64, "server_box_pub": keys.box_pub_b64,
                          "broker_url": settings.broker_url, "data_dir": str(settings.data_dir)}, indent=2))
        return 0
    if args.cmd == "create-user":
        pw = args.password or getpass.getpass("password (min 10 chars): ")
        if len(pw) < 10:
            print("password too short", file=sys.stderr)
            return 1
        with Session(engine) as s:
            if s.exec(select(User).where(User.username == args.username)).first():
                print("user exists", file=sys.stderr)
                return 1
            s.add(User(username=args.username, password_hash=hash_password(pw), role=args.role))
            svc.audit(s, "cli", "user.create", args.username, {"role": args.role})
            s.commit()
        print(f"created {args.role} {args.username!r}")
        return 0
    if args.cmd == "create-token":
        with Session(engine) as s:
            token, _ = svc.create_token(s, args.label, "cli", args.expires_days or None, args.max_uses or None)
            s.commit()
        cfg = svc.agent_config(settings, keys, token)
        cfg["dry_run_only"] = args.dry_run_only
        cfg["tamper_protection"] = not args.no_tamper_protection
        text = json.dumps(cfg, indent=2)
        if args.out:
            with open(args.out, "w") as f:
                f.write(text + "\n")
            print(f"agent config written to {args.out}")
        else:
            print(text)
        return 0
    if args.cmd == "serve":
        logging.basicConfig(level=args.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        asyncio.run(_serve(settings, keys, engine, args))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
