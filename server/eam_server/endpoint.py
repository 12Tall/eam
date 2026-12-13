"""Public file endpoint (DESIGN.md §8): self-signed TLS on a port the admin forwards on the router.

* Certificate: generated once (data/endpoint.crt/.key); agents pin its SHA-256, so no CA or DNS name is needed.
* Discovery: the public IP is detected via api.ipify.org (fallbacks) and the router via UPnP IGD; a
  router WAN address in 100.64.0.0/10 or a private range means CGNAT/double NAT (port forwarding
  from the internet cannot work). The resulting {url, cert_sha256} travels to agents only inside the
  signed + encrypted server.heartbeat.
* Routes: GET/PUT /v1/transfer/{id} with "Authorization: Bearer <token>" (token = HMAC(KEK, id), issued
  inside a signed command). Nothing else is served: no UI, no docs, 404 for everything unknown."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import socket
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from . import blobstore
from . import identity
from .maintenance import mutation, WriteGateMiddleware
from . import protocol as p
from .config import ServerKeys, Settings
from .models import Blob, Device, Rescue, Setting, Transfer, utcnow

log = logging.getLogger("eam.endpoint")

IP_SERVICES = ("https://api.ipify.org", "https://ifconfig.me/ip", "https://checkip.amazonaws.com")
DETECT_EVERY = 15 * 60
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


# ---------------------------------------------------------------- certificate

def ensure_cert(settings: Settings) -> str:
    with mutation(settings.data_dir):
        return _ensure_cert(settings)


def _ensure_cert(settings: Settings) -> str:
    """Create the endpoint key + self-signed certificate if missing. Returns the cert SHA-256 (hex of DER)."""
    crt, key = settings.endpoint_cert_path, settings.endpoint_key_path
    if not crt.exists() or not key.exists():
        priv = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "eam endpoint")])
        now = dt.datetime.now(dt.UTC)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(priv.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(priv.public_key()), critical=False)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(priv, hashes.SHA256()))
        from .config import _write_private
        _write_private(key, priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        _write_private(crt, cert.public_bytes(serialization.Encoding.PEM))
        log.info("generated endpoint certificate %s", crt)
    return cert_sha256(crt)


def cert_sha256(path: Path) -> str:
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


# ---------------------------------------------------------------- tokens

def transfer_token(kek: bytes, transfer_id: str) -> str:
    mac = hmac.new(kek, b"eam/transfer/v1|" + transfer_id.encode(), hashlib.sha256).digest()
    return p.b64e(mac).rstrip("=").replace("+", "-").replace("/", "_")


# ---------------------------------------------------------------- public IP / UPnP

def _valid_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def detect_public_ip(timeout: float = 5.0) -> tuple[str | None, str]:
    """(ip, source) from the first IP echo service that answers."""
    errors = []
    for url in IP_SERVICES:
        try:
            r = httpx.get(url, timeout=timeout, headers={"User-Agent": identity.HTTP_USER_AGENT})
            ip = _valid_ip(r.text) if r.status_code == 200 else None
            if ip:
                return ip, urlparse(url).hostname or url
            errors.append(f"{url}: HTTP {r.status_code}")
        except httpx.HTTPError as e:
            errors.append(f"{url}: {type(e).__name__}")
    return None, "; ".join(errors)


SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_TARGETS = ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:service:WANIPConnection:1")
WAN_SERVICES = ("urn:schemas-upnp-org:service:WANIPConnection:", "urn:schemas-upnp-org:service:WANPPPConnection:")


def _ssdp_locations(timeout: float) -> list[tuple[str, str]]:
    """[(location url, responder ip)] from SSDP M-SEARCH responses."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(0.3)
    found: list[tuple[str, str]] = []
    try:
        for st in SSDP_TARGETS:
            msg = (f"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n")
            sock.sendto(msg.encode(), SSDP_ADDR)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, (addr, _) = sock.recvfrom(4096)
            except TimeoutError:
                continue
            m = re.search(rb"^location:\s*(\S+)", data, re.I | re.M)
            if m:
                loc = m.group(1).decode(errors="replace")
                if (loc, addr) not in found:
                    found.append((loc, addr))
    finally:
        sock.close()
    return found


def parse_igd_description(xml: bytes, location: str) -> list[tuple[str, str]]:
    """[(service type, absolute control URL)] of WAN IP/PPP connection services."""
    root = ElementTree.fromstring(xml)
    ns = {"d": "urn:schemas-upnp-org:device-1-0"}
    base = (root.findtext("d:URLBase", default="", namespaces=ns) or location).strip()
    out = []
    for svc in root.iter("{urn:schemas-upnp-org:device-1-0}service"):
        st = (svc.findtext("d:serviceType", default="", namespaces=ns) or "").strip()
        ctl = (svc.findtext("d:controlURL", default="", namespaces=ns) or "").strip()
        if ctl and st.startswith(WAN_SERVICES):
            out.append((st, urljoin(base, ctl)))
    return out


def parse_external_ip(xml: bytes) -> str | None:
    m = re.search(rb"<NewExternalIPAddress>\s*([^<\s]+)\s*</NewExternalIPAddress>", xml)
    return _valid_ip(m.group(1).decode()) if m else None


def upnp_external_ip(timeout: float = 2.5) -> tuple[str | None, str]:
    """Router WAN address via UPnP IGD. Only follows description URLs on the responder's own address."""
    try:
        locations = _ssdp_locations(timeout)
    except OSError as e:
        return None, f"SSDP: {e}"
    if not locations:
        return None, "no UPnP gateway answered (UPnP off, or the server runs in a bridged container)"
    for loc, responder in locations:
        if urlparse(loc).hostname != responder:
            continue  # do not let a LAN host point us elsewhere
        try:
            desc = httpx.get(loc, timeout=3)
            for st, ctl in parse_igd_description(desc.content, loc):
                if urlparse(ctl).hostname != responder:
                    continue
                body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                        f'<u:GetExternalIPAddress xmlns:u="{st}"/></s:Body></s:Envelope>')
                r = httpx.post(ctl, content=body, timeout=3, headers={
                    "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#GetExternalIPAddress"'})
                ip = parse_external_ip(r.content)
                if ip:
                    return ip, f"UPnP {responder}"
        except (httpx.HTTPError, ElementTree.ParseError) as e:
            log.debug("UPnP %s: %s", loc, e)
    return None, "UPnP gateway found but it did not report a WAN address"


def classify_nat(public_ip: str | None, router_ip: str | None) -> str:
    """ok | cgnat | double_nat | mismatch | unknown."""
    if not router_ip:
        return "unknown"
    ip = ipaddress.ip_address(router_ip)
    if ip in CGNAT_NET:
        return "cgnat"
    if any(ip in net for net in RFC1918):
        return "double_nat"
    if public_ip and router_ip != public_ip:
        return "mismatch"
    return "ok"


# ---------------------------------------------------------------- settings / status

DEFAULT_CONFIG = {"enabled": True, "host": "", "port": 8443}


def get_config(s: Session) -> dict[str, Any]:
    row = s.get(Setting, "endpoint")
    cfg = dict(DEFAULT_CONFIG)
    if row:
        cfg.update(json.loads(row.value))
    return cfg


def set_config(s: Session, cfg: dict[str, Any]) -> dict[str, Any]:
    host = str(cfg.get("host") or "").strip().lower()
    if host and not re.fullmatch(r"[a-z0-9.\-:\[\]]{1,253}", host):
        raise ValueError("invalid host name")
    port = int(cfg.get("port") or 8443)
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    clean = {"enabled": bool(cfg.get("enabled")), "host": host, "port": port}
    row = s.get(Setting, "endpoint") or Setting(key="endpoint", value="{}")
    row.value = json.dumps(clean)
    s.add(row)
    return clean


def get_status(s: Session) -> dict[str, Any]:
    row = s.get(Setting, "endpoint_status")
    return json.loads(row.value) if row else {}


def public_endpoint(s: Session) -> dict[str, str] | None:
    """The {url, cert_sha256} sent in server.heartbeat, or None if disabled / unknown."""
    st = get_status(s)
    return st.get("public") or None


def compute_public(cfg: dict[str, Any], status: dict[str, Any], cert_fp: str) -> dict[str, str] | None:
    if not cfg.get("enabled") or not cert_fp:  # no certificate = endpoint not running in this server
        return None
    host = cfg.get("host") or status.get("public_ip")
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # IPv6 literal
    return {"url": f"https://{host}:{cfg['port']}", "cert_sha256": cert_fp}


class EndpointManager:
    """Detects the public address periodically and keeps Setting 'endpoint_status' current."""

    def __init__(self, settings: Settings, engine: Engine, cert_fp: str):
        self.settings, self.engine, self.cert_fp = settings, engine, cert_fp
        self._trigger = asyncio.Event()

    def trigger(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        if loop:
            loop.call_soon_threadsafe(self._trigger.set)
        else:
            self._trigger.set()

    def detect(self) -> dict[str, Any]:
        status: dict[str, Any] = {"checked_at": int(time.time())}
        if self.settings.public_ip_detect:
            ip, src = detect_public_ip()
            status.update(public_ip=ip, public_ip_source=src if ip else "", public_ip_error="" if ip else src)
        else:
            status.update(public_ip=None, public_ip_source="", public_ip_error="detection disabled (EAM_PUBLIC_IP_DETECT=0)")
        if self.settings.upnp:
            rip, rsrc = upnp_external_ip()
            status.update(router_ip=rip, router_source=rsrc if rip else "", router_error="" if rip else rsrc)
        else:
            status.update(router_ip=None, router_source="", router_error="UPnP disabled (EAM_UPNP=0)")
        status["nat"] = classify_nat(status.get("public_ip"), status.get("router_ip"))
        return status

    def refresh(self) -> bool:
        """Detect + store. Returns True if the public endpoint changed."""
        status = self.detect()
        with Session(self.engine) as s:
            cfg = get_config(s)
            old = get_status(s).get("public")
            status["public"] = compute_public(cfg, status, self.cert_fp)
            row = s.get(Setting, "endpoint_status") or Setting(key="endpoint_status", value="{}")
            row.value = json.dumps(status)
            s.add(row)
            s.commit()
        if status["public"] != old:
            log.info("public endpoint: %s (nat=%s)", (status["public"] or {}).get("url"), status["nat"])
        return status["public"] != old

    async def run(self, on_change) -> None:
        while True:
            try:
                if await asyncio.to_thread(self.refresh):
                    on_change()
            except Exception:
                log.exception("endpoint detection failed")
            self._trigger.clear()
            try:
                await asyncio.wait_for(self._trigger.wait(), timeout=DETECT_EVERY)
            except TimeoutError:
                pass


# ---------------------------------------------------------------- HTTPS app

def create_endpoint_app(settings: Settings, keys: ServerKeys, engine: Engine) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(WriteGateMiddleware, root=settings.data_dir)
    blob_dir = settings.blob_dir

    def not_found() -> Response:
        return JSONResponse({"detail": "Not Found"}, status_code=404)

    def authorise(request: Request, tid: str, direction: str) -> Transfer | None:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{32}", tid):
            return None
        if not hmac.compare_digest(auth[7:].strip(), transfer_token(keys.kek, tid)):
            return None
        with Session(engine) as s:
            t = s.get(Transfer, tid)
            now = utcnow()
            if (t is None or t.direction != direction or t.completed_at is not None or t.uses >= t.max_uses
                    or t.expires_at.replace(tzinfo=dt.UTC) < now):
                return None
            dev = s.get(Device, t.device_id)
            if dev is None or dev.status not in ("active", "lost"):
                return None
            t.uses += 1
            t.last_used_at = now
            s.add(t)
            s.commit()
            s.refresh(t)
            return t

    @app.get("/v1/ping")
    def ping():
        return {"ok": True}

    @app.get("/v1/transfer/{tid}")
    def download(tid: str, request: Request):
        t = authorise(request, tid, "down")
        if t is None or not t.blob_id:
            return not_found()
        with Session(engine) as s:
            blob = s.get(Blob, t.blob_id)
        path = blob_dir / t.blob_id
        if blob is None or blob.deleted_at is not None or not path.exists():
            return not_found()
        log.info("transfer %s: device %s downloads %s (%d bytes)", tid, t.device_id, blob.kind, blob.size)
        return StreamingResponse(blobstore.read_blob(path, keys.kek, blob.id), media_type="application/octet-stream",
                                 headers={"Content-Length": str(blob.size), "X-EAM-SHA256": blob.sha256})

    @app.put("/v1/transfer/{tid}")
    async def upload(tid: str, request: Request):
        t = await asyncio.to_thread(authorise, request, tid, "up")
        if t is None:
            return not_found()
        want_sha = request.headers.get("x-eam-sha256", "").lower()
        try:
            length = int(request.headers.get("content-length", "-1"))
        except ValueError:
            length = -1
        if length < 0 or not re.fullmatch(r"[0-9a-f]{64}", want_sha):
            return JSONResponse({"detail": "Content-Length and X-EAM-SHA256 required"}, status_code=400)
        if length > t.max_bytes:
            return JSONResponse({"detail": f"too large (max {t.max_bytes} bytes)"}, status_code=413)
        blob_id = uuid.uuid4().hex
        w = blobstore.BlobWriter(blob_dir / blob_id, keys.kek, blob_id)
        try:
            async for chunk in request.stream():
                if w.size + len(chunk) > t.max_bytes:
                    raise ValueError("upload exceeds the authorised size")
                await asyncio.to_thread(w.write, chunk)
            size, sha = await asyncio.to_thread(w.close)
        except Exception as e:
            w.abort()
            log.warning("transfer %s: upload failed: %s", tid, e)
            return JSONResponse({"detail": "upload failed"}, status_code=400)
        if size != length or sha != want_sha:
            (blob_dir / blob_id).unlink(missing_ok=True)
            return JSONResponse({"detail": "size or sha256 mismatch"}, status_code=400)
        await asyncio.to_thread(_complete_upload, engine, t, blob_id, size, sha)
        log.info("transfer %s: device %s uploaded %d bytes", tid, t.device_id, size)
        return JSONResponse({"ok": True, "size": size}, status_code=201)

    return app


def _complete_upload(engine: Engine, t: Transfer, blob_id: str, size: int, sha: str) -> None:
    from .services import audit, device_event
    with Session(engine) as s:
        tr = s.get(Transfer, t.id)
        tr.completed_at, tr.blob_id = utcnow(), blob_id
        s.add(tr)
        s.add(Blob(id=blob_id, kind="rescue", filename=f"rescue-{t.device_id[:8]}-{blob_id[:8]}.zip", size=size,
                   sha256=sha, device_id=t.device_id, created_by="device"))
        if t.command_id:
            for r in s.exec(select(Rescue).where(Rescue.command_id == t.command_id)).all():
                r.status, r.blob_id, r.size, r.sha256 = "uploaded", blob_id, size, sha
                r.completed_at = r.completed_at or utcnow()
                s.add(r)
        audit(s, "device", "rescue.uploaded", t.device_id, {"transfer": t.id, "bytes": size})
        device_event(s, t.device_id, "rescue.uploaded", {"bytes": size})
        s.commit()
