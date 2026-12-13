"""FastAPI app: admin web UI (Jinja2 + htmx)."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_
from sqlalchemy.engine import Engine
from sqlmodel import Session, col, select
from starlette.middleware.sessions import SessionMiddleware

from . import backup
from . import blobstore
from . import endpoint as ep
from . import housekeep
from . import identity
from . import notify, outbox
from . import services as svc
from .auth import LoginRequired, authenticate, check_csrf, csrf_token, current_user, hash_password, require
from .config import ServerKeys, Settings
from .i18n import LANGS, pick_lang, translate
from .models import (ROLES, AuditLog, Blob, Command, Device, DeviceEvent, EnrollToken, RecoveryKey, Rescue, User,
                     utcnow)
from .mqtt_worker import MqttWorker
from .maintenance import mutation, WriteGateMiddleware

log = logging.getLogger("eam.web")
BACKUP_NOW_PATH = "/settings/backup-now"
HERE = Path(__file__).parent


# ---------------------------------------------------------------- template helpers

def fmt_dt(d: datetime | int | None) -> str:
    if not d:
        return "—"
    if isinstance(d, (int, float)):
        d = datetime.fromtimestamp(d, UTC)
    elif d.tzinfo is None:
        d = d.replace(tzinfo=UTC)
    return d.astimezone().strftime("%Y-%m-%d %H:%M")


def fmt_bytes(n: int | float | None) -> str:
    if not n:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def ago(d: datetime | None, lang: str = "en") -> str:
    if not d:
        return "—"
    secs = int((utcnow() - d).total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs >= size:
            return translate(lang, "ago." + unit, n=secs // size)
    return translate(lang, "ago.now")


def secs_until(d: datetime | None) -> float:
    if not d:
        return 0
    if d.tzinfo is None:
        d = d.replace(tzinfo=UTC)
    return (d - utcnow()).total_seconds()


templates = Jinja2Templates(directory=str(HERE / "templates"))
templates.env.filters.update(dt=fmt_dt, bytes=fmt_bytes, fromjson=json.loads)
templates.env.globals.update(secs_until=secs_until)
templates.env.globals.update(LANGS=LANGS, ROLES=ROLES, IMPLEMENTED_ACTIONS=svc.IMPLEMENTED_ACTIONS,
                             FORM_ACTIONS=svc.FORM_ACTIONS, CHANGING_ACTIONS=svc.CHANGING_ACTIONS,
                             ENCRYPTION_METHODS=svc.ENCRYPTION_METHODS, SCRIPT_SHELLS=svc.SCRIPT_SHELLS,
                             role_at_least=svc.role_at_least, ACTION_ROLES=svc.ACTION_ROLES)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def create_app(settings: Settings, keys: ServerKeys, engine: Engine) -> FastAPI:
    worker = MqttWorker(settings, keys, engine)
    cert_fp = ep.ensure_cert(settings) if settings.endpoint_enabled else ""
    ep_mgr = ep.EndpointManager(settings, engine, cert_fp)
    loop_ref: dict[str, asyncio.AbstractEventLoop] = {}

    async def _backup_loop():
        if len(settings.backup_passphrase) < backup.MIN_PASSPHRASE:
            log.error("scheduled backups disabled: EAM_BACKUP_PASSPHRASE is too short")
            return
        while True:
            await asyncio.sleep(settings.backup_interval_h * 3600)
            try:
                out = await asyncio.to_thread(backup.scheduled, settings, keys.db_key)
                log.info("scheduled backup written: %s", out)
            except Exception:  # noqa: BLE001 - a failed backup must not stop the server
                log.exception("scheduled backup failed")
                occurred_at = time.time()
                try:
                    await asyncio.to_thread(outbox.record_backup_failure, engine, settings, occurred_at)
                except Exception:
                    # The DB itself may be unavailable: no recursive alert or secret-bearing traceback.
                    log.warning("backup failure notification could not be queued")

    def _sweep() -> dict[str, int]:
        with mutation(settings.data_dir), db() as s:
            counts = housekeep.sweep(settings, keys, s, svc.get_policy(s))
            s.commit()
            return counts

    async def _housekeep_loop():
        while True:
            await asyncio.sleep(housekeep.INTERVAL_H * 3600)
            try:
                counts = await asyncio.to_thread(_sweep)
                if any(counts.values()):
                    log.info("housekeeping removed %s", counts)
            except Exception:  # noqa: BLE001 - housekeeping must never stop the server
                log.exception("housekeeping sweep failed")

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        loop_ref["loop"] = asyncio.get_running_loop()
        tasks = []
        if settings.mqtt_enabled:
            tasks.append(asyncio.create_task(worker.run()))
        if settings.endpoint_enabled:
            tasks.append(asyncio.create_task(ep_mgr.run(worker.heartbeat_now)))
        if settings.backup_interval_h > 0 and settings.backup_dir and settings.backup_passphrase:
            tasks.append(asyncio.create_task(_backup_loop()))
            log.info("scheduled backups every %dh to %s", settings.backup_interval_h, settings.backup_dir)
        tasks.append(asyncio.create_task(_housekeep_loop()))
        tasks.append(asyncio.create_task(outbox.run(engine, settings)))
        yield
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title=identity.PRODUCT_NAME, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine, app.state.worker, app.state.settings, app.state.keys = engine, worker, settings, keys
    app.state.endpoint = ep_mgr
    notify.configure(settings)  # high-signal event alerts (data/notify.json; off by default)
    app.add_middleware(WriteGateMiddleware, root=settings.data_dir, excluded_posts=(BACKUP_NOW_PATH,))
    app.add_middleware(SessionMiddleware, secret_key=keys.session_secret, session_cookie="eam_session",
                       max_age=12 * 3600, same_site="lax", https_only=settings.cookie_secure)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    def db() -> Session:
        return Session(engine, expire_on_commit=False)

    def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        lang = pick_lang(request)
        user = getattr(request.state, "user", None)
        ctx.update(request=request, user=user, lang=lang, brand=identity.PRODUCT_NAME, csrf=csrf_token(request),
                   t=lambda key, **kw: translate(lang, key, **kw), ago=lambda d: ago(d, lang),
                   mqtt_ok=worker.connected or not settings.mqtt_enabled)
        if user is not None:
            with db() as s:
                ctx["pending_count"] = s.exec(select(func.count()).select_from(Device).where(Device.status == "pending")).one()
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        target = "/login?next=" + quote(request.url.path)
        if request.headers.get("HX-Request"):
            return Response(status_code=204, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException):
        if exc.status_code in (403, 404):
            return render(request, "error.html", status_code=exc.status_code, code=exc.status_code, detail=exc.detail)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    # ------------------------------------------------------------ auth

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/devices"):
        return render(request, "login.html", next=next, error=None)

    @app.post("/login", dependencies=[Depends(check_csrf)])
    def login(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form("/devices")):
        with db() as s:
            user = authenticate(s, username.strip(), password)
            if user is None:
                svc.audit(s, username[:50], "login.failed", ip=client_ip(request))
                s.commit()
                return render(request, "login.html", status_code=401, next=next, error=True)
            user.last_login = utcnow()
            s.add(user)
            svc.audit(s, user.username, "login", ip=client_ip(request))
            s.commit()
        lang = request.session.get("lang")
        request.session.clear()
        request.session.update(uid=user.id, pwv=user.password_hash[-16:], lang=lang or user.lang)
        safe_next = next if next.startswith("/") and not next.startswith("//") else "/devices"
        return RedirectResponse(safe_next, status_code=303)

    @app.post("/logout", dependencies=[Depends(check_csrf)])
    def logout(request: Request):
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/lang/{code}")
    def set_lang(request: Request, code: str):
        if code not in LANGS:
            raise HTTPException(404)
        request.session["lang"] = code
        if request.session.get("uid"):
            with db() as s:
                u = s.get(User, request.session["uid"])
                if u:
                    u.lang = code
                    s.add(u)
                    s.commit()
        back = request.headers.get("referer") or "/devices"
        resp = RedirectResponse(back, status_code=303)
        resp.set_cookie("lang", code, max_age=365 * 86400, samesite="lax")
        return resp

    # ------------------------------------------------------------ private broker hooks (deploy/emqx)

    def broker_hook(request: Request) -> None:
        secret = settings.broker_hook_secret
        if not secret or not hmac.compare_digest(request.headers.get("x-eam-broker-secret", "").encode(), secret.encode()):
            raise HTTPException(404)

    @app.post("/mqtt/auth")
    async def mqtt_auth(request: Request):
        broker_hook(request)
        body = await request.json()

        def run():
            with db() as s:
                worker.tags.refresh(s)
                return svc.broker_authenticate(s, settings, worker.tags, str(body.get("username") or ""),
                                               str(body.get("password") or ""), str(body.get("clientid") or ""))
        return JSONResponse(await asyncio.to_thread(run))

    @app.post("/mqtt/acl")
    async def mqtt_acl(request: Request):
        broker_hook(request)
        body = await request.json()
        res = svc.broker_authorize(keys, worker.tags, str(body.get("username") or ""), str(body.get("topic") or ""),
                                   str(body.get("action") or ""))
        return JSONResponse(res)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "mqtt": worker.connected}

    @app.get("/")
    def root():
        return RedirectResponse("/devices", status_code=303)

    # ------------------------------------------------------------ devices

    def device_query(s: Session, status: str, q: str):
        stmt = select(Device)
        if status == "silent":
            days = svc.get_policy(s)["silent_days"]
            rows = s.exec(stmt.where(col(Device.status).in_(("active", "lost"))).order_by(col(Device.hostname))).all()
            return [d for d in rows if svc.is_silent(d, days)]
        if status == "alerts":
            ids = list(svc.tamper_alerts(s))
            return s.exec(stmt.where(col(Device.id).in_(ids)).order_by(col(Device.hostname))).all() if ids else []
        if status == "online":
            stmt = stmt.where(Device.online == True, col(Device.status).in_(("active", "lost")))  # noqa: E712
        elif status:
            stmt = stmt.where(Device.status == status)
        else:
            stmt = stmt.where(col(Device.status).in_(("active", "lost")))
        if q:
            like = f"%{q}%"
            stmt = stmt.where(or_(col(Device.hostname).ilike(like), col(Device.serial).ilike(like),
                                  col(Device.console_user).ilike(like), col(Device.id).ilike(like),
                                  col(Device.public_ip).ilike(like)))
        return s.exec(stmt.order_by(col(Device.status) == "lost", col(Device.hostname))).all()

    @app.get("/devices", response_class=HTMLResponse)
    def devices(request: Request, status: str = "", q: str = "", user: User = Depends(require("viewer"))):
        with db() as s:
            rows = device_query(s, status, q)
            counts = dict(s.exec(select(Device.status, func.count()).group_by(Device.status)).all())
            online = s.exec(select(func.count()).select_from(Device).where(Device.online == True)).one()  # noqa: E712
            silent_days = svc.get_policy(s)["silent_days"]
            managed = s.exec(select(Device).where(col(Device.status).in_(("active", "lost")))).all()
            silent = {d.id for d in managed if svc.is_silent(d, silent_days)}
            alerts = svc.tamper_alerts(s)
        tpl = "_devices_table.html" if request.headers.get("HX-Request") else "devices.html"
        return render(request, tpl, devices=rows, status=status, q=q, counts=counts, online=online, silent=silent,
                      alerts=alerts, silent_days=silent_days)

    @app.get("/devices/{device_id}", response_class=HTMLResponse)
    def device_detail(request: Request, device_id: str, tab: str = "overview", user: User = Depends(require("viewer"))):
        with db() as s:
            dev = s.get(Device, device_id)
            if dev is None:
                raise HTTPException(404)
            cmds = s.exec(select(Command).where(Command.device_id == device_id).order_by(col(Command.created_at).desc()).limit(50)).all()
            events = s.exec(select(DeviceEvent).where(DeviceEvent.device_id == device_id).order_by(col(DeviceEvent.id).desc()).limit(100)).all()
            rkeys = s.exec(select(RecoveryKey).where(RecoveryKey.device_id == device_id).order_by(col(RecoveryKey.superseded_at).is_not(None), RecoveryKey.mount)).all()
            same_serial = []
            if dev.serial:
                same_serial = s.exec(select(Device).where(Device.serial == dev.serial, Device.id != dev.id)).all()
            rescues = s.exec(select(Rescue).where(Rescue.device_id == device_id).order_by(col(Rescue.id).desc()).limit(50)).all()
            builds = s.exec(select(Blob).where(Blob.kind == "update", col(Blob.deleted_at).is_(None))
                            .order_by(col(Blob.created_at).desc())).all()
            endpoint = ep.public_endpoint(s)
            alerts = svc.tamper_alerts(s, [device_id]).get(device_id, 0)
            silent = svc.is_silent(dev, svc.get_policy(s)["silent_days"])
            wipe_otp = svc.wipe_otp_required(s, settings)
        return render(request, "device.html", wipe_otp=wipe_otp, alerts=alerts, silent=silent, is_tamper=svc.is_tamper, dev=dev, inv=dev.inv(), caps=dev.caps(), tab=tab, commands=cmds,
                      events=events, rkeys=rkeys, same_serial=same_serial, lock_state=svc.lock_state(list(cmds)),
                      rescues=rescues, builds=builds, endpoint=endpoint)

    @app.get("/devices/{device_id}/commands", response_class=HTMLResponse)
    def device_commands(request: Request, device_id: str, user: User = Depends(require("viewer"))):
        with db() as s:
            dev = s.get(Device, device_id)
            if dev is None:
                raise HTTPException(404)
            cmds = s.exec(select(Command).where(Command.device_id == device_id).order_by(col(Command.created_at).desc()).limit(50)).all()
        return render(request, "_commands.html", dev=dev, commands=cmds)

    @app.post("/devices/{device_id}/approve", dependencies=[Depends(check_csrf)])
    def approve(request: Request, device_id: str, user: User = Depends(require("admin"))):
        with db() as s:
            out = svc.approve_device(s, device_id, user.username, client_ip(request), keys)
            s.commit()
        worker.submit(out)
        return RedirectResponse(request.headers.get("referer") or "/enrollments", status_code=303)

    @app.post("/devices/{device_id}/reject", dependencies=[Depends(check_csrf)])
    def reject(request: Request, device_id: str, user: User = Depends(require("admin"))):
        with db() as s:
            out = svc.reject_device(s, device_id, user.username, client_ip(request))
            s.commit()
        worker.submit(out)
        return RedirectResponse(request.headers.get("referer") or "/enrollments", status_code=303)

    @app.post("/devices/{device_id}/status", dependencies=[Depends(check_csrf)])
    def device_status(request: Request, device_id: str, status: str = Form(...), user: User = Depends(require("operator"))):
        if status == "retired" and not svc.role_at_least(user.role, "admin"):
            raise HTTPException(403)
        with db() as s:
            svc.set_device_status(s, device_id, status, user.username, client_ip(request))
            s.commit()
        return RedirectResponse(f"/devices/{device_id}", status_code=303)

    @app.post("/devices/{device_id}/notes", dependencies=[Depends(check_csrf)])
    def device_notes(request: Request, device_id: str, notes: str = Form(""), user: User = Depends(require("operator"))):
        with db() as s:
            dev = s.get(Device, device_id)
            if dev is None:
                raise HTTPException(404)
            dev.notes = notes[:2000]
            s.add(dev)
            svc.audit(s, user.username, "device.notes", device_id, ip=client_ip(request))
            s.commit()
        return RedirectResponse(f"/devices/{device_id}", status_code=303)

    @app.post("/devices/{device_id}/command", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    async def device_command(request: Request, device_id: str, user: User = Depends(require("operator"))):
        form = dict(await request.form())
        action = str(form.get("action", ""))
        dry_run = str(form.get("dry_run", "")).lower() in ("1", "true", "on")
        needed = svc.ACTION_ROLES.get(action)
        if needed is None or action not in svc.FORM_ACTIONS + svc.WIPE_ACTIONS:
            raise HTTPException(400, "action not available in this form")
        if not svc.role_at_least(user.role, needed):
            raise HTTPException(403)
        with db() as s:
            dev = s.get(Device, device_id)
            if dev is None or dev.status not in ("active", "lost"):
                raise HTTPException(404)
            try:
                params = svc.build_params(action, form)
                if action in svc.WIPE_ACTIONS:
                    params = svc.confirm_wipe(dev, str(form.get("confirm", "")), dry_run, params)
                    if not dry_run and svc.wipe_otp_required(s, settings) \
                            and not svc.check_wipe_otp(device_id, user.id, str(form.get("otp", ""))):
                        raise ValueError("wrong or expired one-time code (request a new one)")
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            svc.create_command(s, device_id, action, params, dry_run, user.username, client_ip(request))
            s.commit()
        worker.wake()
        return device_commands(request, device_id, user)

    @app.post("/devices/{device_id}/wipe-otp", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def device_wipe_otp(request: Request, device_id: str, user: User = Depends(require("admin"))):
        lang = pick_lang(request)
        with db() as s:
            dev = s.get(Device, device_id)
            if dev is None or dev.status not in ("active", "lost"):
                raise HTTPException(404)
            if not notify.load(settings)["enabled"]:
                return HTMLResponse(f'<span class="bad-text small">{translate(lang, "otp.no_alerts")}</span>')
            code = svc.issue_wipe_otp(device_id, user.id)
            svc.audit(s, user.username, "wipe.otp", device_id, ip=client_ip(request))
            s.commit()
        notify.send("Wipe confirmation code",
                    f"{dev.hostname or dev.id}: code {code} (valid 10 min), requested by {user.username}", "urgent", "warning")
        return HTMLResponse(f'<span class="ok-text small">{translate(lang, "otp.sent")}</span>')

    @app.post("/devices/{device_id}/lost-mode", dependencies=[Depends(check_csrf)])
    def device_lost_mode(request: Request, device_id: str, dry_run: bool = Form(False), notice: str = Form(""),
                         user: User = Depends(require("operator"))):
        with db() as s:
            try:
                svc.lost_mode(s, device_id, user.username, dry_run, notice.strip()[:500], client_ip(request))
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            s.commit()
        worker.wake()
        return RedirectResponse(f"/devices/{device_id}?tab=commands", status_code=303)

    # ------------------------------------------------------------ data: push, update, browse, rescue

    def active_device(s: Session, device_id: str) -> Device:
        dev = s.get(Device, device_id)
        if dev is None or dev.status not in ("active", "lost"):
            raise HTTPException(404)
        return dev

    @app.post("/devices/{device_id}/push", dependencies=[Depends(check_csrf)])
    def device_push(request: Request, device_id: str, file: UploadFile = File(...), dest: str = Form(...),
                    overwrite: bool = Form(False), dry_run: bool = Form(False), user: User = Depends(require("admin"))):
        with db() as s:
            active_device(s, device_id)
            try:
                blob = svc.store_blob(settings, keys, s, file.file, kind="push", filename=file.filename or "file",
                                      actor=user.username)
                svc.push_file(s, device_id, blob, dest, overwrite, dry_run, user.username, client_ip(request))
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            s.commit()
        worker.wake()
        return RedirectResponse(f"/devices/{device_id}?tab=commands", status_code=303)

    @app.post("/devices/{device_id}/update", dependencies=[Depends(check_csrf)])
    def device_update(request: Request, device_id: str, build_id: str = Form(...), dry_run: bool = Form(False),
                      user: User = Depends(require("admin"))):
        with db() as s:
            active_device(s, device_id)
            build = s.get(Blob, build_id)
            if build is None or build.deleted_at is not None:
                raise HTTPException(404)
            try:
                svc.update_agent(s, device_id, build, dry_run, user.username, client_ip(request))
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            s.commit()
        worker.wake()
        return RedirectResponse(f"/devices/{device_id}?tab=commands", status_code=303)

    @app.post("/devices/{device_id}/fs", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def device_fs_list(request: Request, device_id: str, path: str = Form(""), offset: int = Form(0),
                       user: User = Depends(require("admin"))):
        with db() as s:
            active_device(s, device_id)
            c = svc.create_command(s, device_id, "fs.list", svc.build_params("fs.list", {"path": path, "offset": offset}),
                                   False, user.username, client_ip(request))
            s.commit()
        worker.wake()
        return render(request, "_fs.html", dev_id=device_id, cmd=c, path=path, listing=None)

    @app.get("/devices/{device_id}/fs/{command_id}", response_class=HTMLResponse)
    def device_fs_result(request: Request, device_id: str, command_id: str, user: User = Depends(require("admin"))):
        with db() as s:
            c = s.get(Command, command_id)
            if c is None or c.device_id != device_id or c.action != "fs.list":
                raise HTTPException(404)
        r = c.result_obj()
        listing = r.get("data") if c.status == "succeeded" else None
        return render(request, "_fs.html", dev_id=device_id, cmd=c, path=json.loads(c.params).get("path", ""),
                      listing=listing, error=r.get("error"))

    @app.post("/devices/{device_id}/rescue", dependencies=[Depends(check_csrf)])
    async def device_rescue(request: Request, device_id: str, user: User = Depends(require("admin"))):
        form = await request.form()
        paths = [str(x) for x in form.getlist("paths")] + str(form.get("extra_paths") or "").splitlines()
        dry_run = str(form.get("dry_run", "")).lower() in ("1", "true", "on")
        with db() as s:
            active_device(s, device_id)
            try:
                svc.start_rescue(s, settings, device_id, paths, str(form.get("target") or "filekiwi"), dry_run,
                                 user.username, client_ip(request))
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            s.commit()
        worker.wake()
        return RedirectResponse(f"/devices/{device_id}?tab=data", status_code=303)

    @app.post("/rescues/{rescue_id}/reveal", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def rescue_reveal(request: Request, rescue_id: int, user: User = Depends(require("admin"))):
        with db() as s:
            r = s.get(Rescue, rescue_id)
            if r is None:
                raise HTTPException(404)
            secret = svc.open_rescue_secret(keys.kek, r)
            r.reveal_count += 1
            s.add(r)
            svc.audit(s, user.username, "rescue.reveal", r.device_id, {"rescue": r.id}, client_ip(request))
            s.commit()
        return render(request, "_rescue_secret.html", secret=secret)

    @app.get("/rescues/{rescue_id}/download")
    def rescue_download(request: Request, rescue_id: int, user: User = Depends(require("admin"))):
        with db() as s:
            r = s.get(Rescue, rescue_id)
            blob = s.get(Blob, r.blob_id) if r and r.blob_id else None
            if r is None or blob is None or blob.deleted_at is not None:
                raise HTTPException(404)
            svc.audit(s, user.username, "rescue.download", r.device_id, {"rescue": r.id, "bytes": blob.size}, client_ip(request))
            s.commit()
        path = settings.blob_dir / blob.id
        return StreamingResponse(blobstore.read_blob(path, keys.kek, blob.id), media_type="application/zip",
                                 headers={"Content-Length": str(blob.size),
                                          "Content-Disposition": f'attachment; filename="{blob.filename}"'})

    @app.post("/commands/{command_id}/cancel", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def command_cancel(request: Request, command_id: str, user: User = Depends(require("operator"))):
        with db() as s:
            c = s.get(Command, command_id)
            if c is None:
                raise HTTPException(404)
            svc.cancel_command(s, command_id, user.username, client_ip(request))
            s.commit()
        return device_commands(request, c.device_id, user)

    @app.post("/devices/{device_id}/uninstall-code", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def reveal_uninstall_code(request: Request, device_id: str, user: User = Depends(require("admin"))):
        with db() as s:
            if s.get(Device, device_id) is None:
                raise HTTPException(404)
            svc.audit(s, user.username, "device.uninstall_code", device_id, ip=client_ip(request))
            s.commit()
        return HTMLResponse(f'<code class="secret">{svc.uninstall_code(keys.kek, device_id)}</code>')

    @app.post("/recovery-keys/{key_id}/reveal", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def reveal_key(request: Request, key_id: int, user: User = Depends(require("admin"))):
        with db() as s:
            rk = s.get(RecoveryKey, key_id)
            if rk is None or rk.destroyed_at is not None:
                raise HTTPException(404)
            secret = svc.open_secret(keys.kek, rk)
            rk.reveal_count += 1
            s.add(rk)
            svc.audit(s, user.username, "recoverykey.reveal", rk.device_id,
                      {"mount": rk.mount, "protector_id": rk.protector_id}, client_ip(request))
            s.commit()
        return HTMLResponse(f'<code class="secret">{secret}</code>')

    # ------------------------------------------------------------ enrollment

    @app.get("/enrollments", response_class=HTMLResponse)
    def enrollments(request: Request, user: User = Depends(require("viewer"))):
        with db() as s:
            pending = s.exec(select(Device).where(Device.status == "pending").order_by(Device.created_at)).all()
            rejected = s.exec(select(Device).where(Device.status == "rejected").order_by(col(Device.created_at).desc()).limit(50)).all()
            serials = {d.serial for d in pending if d.serial}
            known = {}
            if serials:
                for d in s.exec(select(Device).where(col(Device.serial).in_(serials), col(Device.status).in_(("active", "lost", "retired")))).all():
                    known.setdefault(d.serial, []).append(d)
            tokens = {t.id: t.label for t in s.exec(select(EnrollToken)).all()}
        return render(request, "enrollments.html", pending=pending, rejected=rejected, known=known, tokens=tokens)

    @app.get("/tokens", response_class=HTMLResponse)
    def tokens_page(request: Request, user: User = Depends(require("admin"))):
        with db() as s:
            rows = s.exec(select(EnrollToken).order_by(col(EnrollToken.created_at).desc())).all()
        return render(request, "tokens.html", tokens=rows, created=None)

    @app.post("/tokens", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def tokens_create(request: Request, label: str = Form(""), expires_days: int = Form(30), max_uses: int = Form(0),
                      dry_run_only: bool = Form(False), tamper_protection: bool = Form(False),
                      user: User = Depends(require("admin"))):
        with db() as s:
            token, row = svc.create_token(s, label.strip()[:80], user.username, expires_days or None, max_uses or None)
            s.commit()
            rows = s.exec(select(EnrollToken).order_by(col(EnrollToken.created_at).desc())).all()
        cfg = svc.agent_config(settings, keys, token)
        cfg["dry_run_only"] = dry_run_only
        cfg["tamper_protection"] = tamper_protection
        return render(request, "tokens.html", tokens=rows, created=json.dumps(cfg, indent=2), created_label=row.label)

    @app.post("/tokens/{token_id}/revoke", dependencies=[Depends(check_csrf)])
    def tokens_revoke(request: Request, token_id: int, user: User = Depends(require("admin"))):
        with db() as s:
            t = s.get(EnrollToken, token_id)
            if t:
                t.revoked = True
                s.add(t)
                svc.audit(s, user.username, "token.revoke", str(token_id), {"label": t.label}, client_ip(request))
                s.commit()
        return RedirectResponse("/tokens", status_code=303)

    # ------------------------------------------------------------ users / audit / settings

    @app.get("/users", response_class=HTMLResponse)
    def users_page(request: Request, user: User = Depends(require("admin"))):
        with db() as s:
            rows = s.exec(select(User).order_by(User.username)).all()
        return render(request, "users.html", users=rows, error=None)

    @app.post("/users", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    def users_create(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form("viewer"),
                     user: User = Depends(require("admin"))):
        username = username.strip()
        error = None
        if role not in ROLES or not username or len(password) < 10:
            error = "users.invalid"
        with db() as s:
            if not error and s.exec(select(User).where(User.username == username)).first():
                error = "users.exists"
            if not error:
                s.add(User(username=username, password_hash=hash_password(password), role=role))
                svc.audit(s, user.username, "user.create", username, {"role": role}, client_ip(request))
                s.commit()
            rows = s.exec(select(User).order_by(User.username)).all()
        return render(request, "users.html", users=rows, error=error, status_code=400 if error else 200)

    @app.post("/users/{user_id}", dependencies=[Depends(check_csrf)])
    def users_update(request: Request, user_id: int, role: str = Form(...), disabled: bool = Form(False),
                     password: str = Form(""), user: User = Depends(require("admin"))):
        with db() as s:
            u = s.get(User, user_id)
            if u is None or role not in ROLES:
                raise HTTPException(404)
            if u.id == user.id and (role != "admin" or disabled):
                raise HTTPException(403, "you cannot demote or disable yourself")
            changes = {"role": [u.role, role], "disabled": [u.disabled, disabled]}
            u.role, u.disabled = role, disabled
            if password:
                if len(password) < 10:
                    raise HTTPException(400, "password too short")
                u.password_hash = hash_password(password)
                changes["password"] = "reset"
            s.add(u)
            svc.audit(s, user.username, "user.update", u.username, changes, client_ip(request))
            s.commit()
        return RedirectResponse("/users", status_code=303)

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, page: int = 1, user: User = Depends(require("admin"))):
        size = 100
        with db() as s:
            rows = s.exec(select(AuditLog).order_by(col(AuditLog.id).desc()).offset((page - 1) * size).limit(size + 1)).all()
        return render(request, "audit.html", rows=rows[:size], page=page, has_next=len(rows) > size)

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, user: User = Depends(require("admin"))):
        with db() as s:
            policy = svc.get_policy(s)
            ep_cfg, ep_status = ep.get_config(s), ep.get_status(s)
            builds = s.exec(select(Blob).where(Blob.kind == "update", col(Blob.deleted_at).is_(None))
                            .order_by(col(Blob.created_at).desc())).all()
            versions = dict(s.exec(select(Device.agent_version, func.count()).where(col(Device.status).in_(("active", "lost")))
                                   .group_by(Device.agent_version)).all())
            key_gens = dict(s.exec(select(Device.server_gen, func.count()).where(col(Device.status).in_(("active", "lost")))
                                   .group_by(Device.server_gen)).all())
            storage = housekeep.stats(settings, s, policy)
        notify_cfg = notify.load(settings)
        backup_status = backup.status(settings)
        return render(request, "settings.html", backup_status=backup_status, policy=policy, keys=keys, settings=settings,
                      mqtt_connected=worker.connected, mqtt_error=worker.last_error, ep_cfg=ep_cfg, ep_status=ep_status,
                      cert_fp=cert_fp, builds=builds, versions=versions, key_gens=key_gens, storage=storage,
                      notify_cfg=notify_cfg, notify_url=notify.url(notify_cfg))

    @app.post("/settings/endpoint", dependencies=[Depends(check_csrf)])
    async def settings_endpoint(request: Request, enabled: bool = Form(False), host: str = Form(""), port: int = Form(8443),
                                user: User = Depends(require("admin"))):
        with db() as s:
            try:
                cfg = ep.set_config(s, {"enabled": enabled, "host": host, "port": port})
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            svc.audit(s, user.username, "endpoint.update", "", cfg, client_ip(request))
            s.commit()
        if await asyncio.to_thread(ep_mgr.refresh):
            worker.heartbeat_now()
        return RedirectResponse("/settings#endpoint", status_code=303)

    @app.post("/settings/rotate-keys", dependencies=[Depends(check_csrf)])
    def settings_rotate_keys(request: Request, confirm: str = Form(""), user: User = Depends(require("admin"))):
        if confirm.strip().upper() != "ROTATE":
            raise HTTPException(400, "type ROTATE to confirm")
        from .config import rotate_keys
        gen = rotate_keys(settings, keys)  # updates the running server's keys in place
        with db() as s:
            svc.audit(s, user.username, "server.rotate_keys", str(gen), ip=client_ip(request))
            ids = s.exec(select(Device.id).where(Device.online == True, col(Device.status).in_(("active", "lost")))).all()  # noqa: E712
            s.commit()
        worker.submit([svc.Outgoing(i, "server.rotate", svc.rotate_body(keys)) for i in ids])
        return RedirectResponse("/settings#keys", status_code=303)

    @app.post("/settings/endpoint/detect", dependencies=[Depends(check_csrf)])
    async def settings_endpoint_detect(request: Request, user: User = Depends(require("admin"))):
        if await asyncio.to_thread(ep_mgr.refresh):
            worker.heartbeat_now()
        return RedirectResponse("/settings#endpoint", status_code=303)

    @app.post("/settings/notify", dependencies=[Depends(check_csrf)])
    def settings_notify(request: Request, enabled: bool = Form(False), server: str = Form(""),
                        user: User = Depends(require("admin"))):
        previous = notify.load(settings)
        cfg = notify.save(settings, {**previous, "enabled": enabled, "server": server or notify.DEFAULT_SERVER})
        with db() as s:
            outbox.reconcile(s, settings)
            svc.audit(s, user.username, "notify.update", "", {"enabled": cfg["enabled"],
                      "destination_changed": notify.destination(previous) != notify.destination(cfg)}, client_ip(request))
            s.commit()
        return RedirectResponse("/settings#notify", status_code=303)

    @app.post("/settings/notify/regenerate", dependencies=[Depends(check_csrf)])
    def settings_notify_regen(request: Request, user: User = Depends(require("admin"))):
        notify.regenerate(settings)
        with db() as s:
            outbox.reconcile(s, settings)
            svc.audit(s, user.username, "notify.regenerate", "", ip=client_ip(request))
            s.commit()
        return RedirectResponse("/settings#notify", status_code=303)

    @app.post(BACKUP_NOW_PATH, dependencies=[Depends(check_csrf)])
    async def settings_backup_now(request: Request, user: User = Depends(require("admin"))):
        if not settings.backup_dir or len(settings.backup_passphrase) < backup.MIN_PASSPHRASE:
            raise HTTPException(400, "set EAM_BACKUP_DIR and a long EAM_BACKUP_PASSPHRASE first")
        try:
            out = await asyncio.to_thread(backup.scheduled, settings, keys.db_key)
        except backup.BackupError as e:
            raise HTTPException(400, str(e)) from e
        def record_backup():
            with mutation(settings.data_dir), db() as s:
                svc.audit(s, user.username, "backup.create", out.name, ip=client_ip(request))
                s.commit()
        await asyncio.to_thread(record_backup)
        return RedirectResponse("/settings#backups", status_code=303)

    @app.post("/settings/cleanup-now", dependencies=[Depends(check_csrf)])
    async def settings_cleanup_now(request: Request, user: User = Depends(require("admin"))):
        counts = await asyncio.to_thread(_sweep)
        with db() as s:
            svc.audit(s, user.username, "housekeep.sweep", "", counts, ip=client_ip(request))
            s.commit()
        return RedirectResponse("/settings#storage", status_code=303)

    @app.post("/settings/storage", dependencies=[Depends(check_csrf)])
    def settings_storage(request: Request, rescue_keep_days: int = Form(0), snapshots_kept: int = Form(30),
                         user: User = Depends(require("admin"))):
        with db() as s:
            pol = svc.set_policy(s, {"rescue_keep_days": rescue_keep_days, "snapshots_kept": snapshots_kept})
            svc.audit(s, user.username, "policy.update", "storage",
                      {k: pol[k] for k in ("rescue_keep_days", "snapshots_kept")}, client_ip(request))
            s.commit()
        return RedirectResponse("/settings#storage", status_code=303)

    @app.post("/settings/notify/test", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
    async def settings_notify_test(request: Request, user: User = Depends(require("admin"))):
        ok, detail = await asyncio.to_thread(notify.test, settings)
        cls, key = ("ok-text", "notify.test_ok") if ok else ("bad-text", "notify.test_fail")
        lang = pick_lang(request)
        return HTMLResponse(f'<span class="{cls} small">{translate(lang, key)} ({detail})</span>')

    @app.post("/builds", dependencies=[Depends(check_csrf)])
    def builds_upload(request: Request, file: UploadFile = File(...), version: str = Form(...),
                      user: User = Depends(require("admin"))):
        version = version.strip()
        if not version or len(version) > 50:
            raise HTTPException(400, "version is required")
        with db() as s:
            try:
                svc.store_blob(settings, keys, s, file.file, kind="update", filename=file.filename or "eam-agent.exe",
                               actor=user.username, version=version)
            except ValueError as e:
                raise HTTPException(400, str(e)) from e
            s.commit()
        return RedirectResponse("/settings#builds", status_code=303)

    @app.post("/builds/{build_id}/deploy", dependencies=[Depends(check_csrf)])
    def builds_deploy(request: Request, build_id: str, dry_run: bool = Form(False), user: User = Depends(require("admin"))):
        with db() as s:
            build = s.get(Blob, build_id)
            if build is None or build.kind != "update" or build.deleted_at is not None:
                raise HTTPException(404)
            svc.deploy_build(s, build, dry_run, user.username, client_ip(request))
            s.commit()
        worker.wake()
        return RedirectResponse("/settings#builds", status_code=303)

    @app.post("/builds/{build_id}/delete", dependencies=[Depends(check_csrf)])
    def builds_delete(request: Request, build_id: str, user: User = Depends(require("admin"))):
        with db() as s:
            build = s.get(Blob, build_id)
            if build is None or build.kind != "update":
                raise HTTPException(404)
            build.deleted_at = utcnow()
            s.add(build)
            svc.audit(s, user.username, "build.delete", build.id, {"version": build.version}, client_ip(request))
            s.commit()
        (settings.blob_dir / build_id).unlink(missing_ok=True)
        return RedirectResponse("/settings#builds", status_code=303)

    @app.post("/settings/policy", dependencies=[Depends(check_csrf)])
    def settings_policy(request: Request, heartbeat_s: int = Form(300), inventory_h: int = Form(6),
                        offline_lock_days: int = Form(0), location_windows: bool = Form(False), silent_days: int = Form(7),
                        wipe_require_otp: bool = Form(False),
                        offline_lock_minutes: int = Form(0),  # testing knob; not shown in the UI
                        user: User = Depends(require("admin"))):
        with db() as s:
            pol = svc.set_policy(s, {"heartbeat_s": heartbeat_s, "inventory_s": inventory_h * 3600,
                                     "offline_lock_days": offline_lock_days, "location_windows": location_windows,
                                     "offline_lock_minutes": offline_lock_minutes, "silent_days": silent_days,
                                     "wipe_require_otp": wipe_require_otp})
            svc.audit(s, user.username, "policy.update", "", pol, client_ip(request))
            ids = s.exec(select(Device.id).where(Device.online == True, col(Device.status).in_(("active", "lost")))).all()  # noqa: E712
            s.commit()
        worker.submit([svc.Outgoing(i, "policy", pol) for i in ids])
        return RedirectResponse("/settings", status_code=303)

    return app
