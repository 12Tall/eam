"""Async MQTT worker: receives agent messages, dispatches commands, sends server heartbeats.

All DB work runs in a thread (asyncio.to_thread) so the event loop never blocks on SQLite.
Outbound messages to one device are serialised by a per-device lock so their seq numbers
reach the agent in order."""

from __future__ import annotations

import asyncio
import logging
import ssl
from collections import defaultdict

import aiomqtt
from sqlalchemy.engine import Engine
from sqlmodel import select

from . import protocol as p
from . import services as svc
from .config import ServerKeys, Settings
from .db import session_scope
from .models import Device

log = logging.getLogger("eam.mqtt")

DISPATCH_EVERY = 5.0


class MqttWorker:
    def __init__(self, settings: Settings, keys: ServerKeys, engine: Engine):
        self.settings, self.keys, self.engine = settings, keys, engine
        self.topics = p.Topics(keys.tenant)
        self.tags = svc.TagIndex(keys)
        self.client: aiomqtt.Client | None = None
        self.connected = False
        self.last_error = ""
        self._wake = asyncio.Event()
        self._hb_now = asyncio.Event()
        self._outbox: asyncio.Queue[svc.Outgoing] = asyncio.Queue()
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._loop: asyncio.AbstractEventLoop | None = None

    # ---- called from web handlers (any thread) ----
    def submit(self, out: list[svc.Outgoing]) -> None:
        """Queue messages produced by a web action (approve, ...) and wake the dispatcher."""
        if self._loop is None:
            return
        for o in out:
            self._loop.call_soon_threadsafe(self._outbox.put_nowait, o)
        self.wake()

    def wake(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._wake.set)

    # ---- main loop ----
    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        host, port, use_tls = self.settings.broker()
        backoff = 2
        while True:
            try:
                tls_ctx = ssl.create_default_context(cafile=self.settings.broker_ca_file or None) if use_tls else None
                await asyncio.to_thread(self._rebuild_tags)
                async with aiomqtt.Client(host, port, identifier=f"eam-srv-{self.keys.tenant}", tls_context=tls_ctx,
                                          username=self.settings.broker_username, password=self.settings.broker_password,
                                          keepalive=60, clean_session=False) as client:
                    self.client, self.connected, self.last_error, backoff = client, True, "", 2
                    for t in self.topics.subscriptions:
                        await client.subscribe(t, qos=1)
                    log.info("connected to %s:%s (tls=%s), tenant %s", host, port, use_tls, self.keys.tenant)
                    async with asyncio.TaskGroup() as tg:
                        tg.create_task(self._receiver(client))
                        tg.create_task(self._dispatcher())
                        tg.create_task(self._heartbeats())
            except* aiomqtt.MqttError as eg:
                self.last_error = str(eg.exceptions[0])
                log.warning("mqtt disconnected: %s (retry in %ss)", self.last_error, backoff)
            except* Exception as eg:  # keep the worker alive whatever happens
                self.last_error = repr(eg.exceptions[0])
                log.exception("mqtt worker error", exc_info=eg.exceptions[0])
            self.client, self.connected = None, False
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 120)

    async def _receiver(self, client: aiomqtt.Client) -> None:
        async for msg in client.messages:
            payload = msg.payload if isinstance(msg.payload, (bytes, bytearray)) else str(msg.payload).encode()
            out = await asyncio.to_thread(self._process, str(msg.topic), bytes(payload))
            for o in out:
                await self._send(o)
            if out:
                self.wake()

    def _rebuild_tags(self) -> None:
        with session_scope(self.engine) as s:
            self.tags.rebuild(s)

    def _process(self, topic: str, payload: bytes) -> list[svc.Outgoing]:
        with session_scope(self.engine) as s:
            self.tags.refresh(s)
            return svc.handle_inbound(s, self.keys, self.topics, self.tags, topic, payload)

    async def _dispatcher(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=DISPATCH_EVERY)
            except TimeoutError:
                pass
            self._wake.clear()
            while not self._outbox.empty():
                await self._send(self._outbox.get_nowait())
            due = await asyncio.to_thread(self._due)
            for dev_id, body in due:
                await self._send(svc.Outgoing(dev_id, "cmd", body))
            await asyncio.to_thread(self._housekeeping)

    def _due(self) -> list[tuple[str, dict]]:
        with session_scope(self.engine) as s:
            out = []
            for c in svc.due_commands(s):
                out.append((c.device_id, svc.cmd_body(c, self.keys.kek)))
                svc.mark_sent(c)
                s.add(c)
            return out

    def _housekeeping(self) -> None:
        with session_scope(self.engine) as s:
            self.tags.refresh(s)
            svc.expire_and_timeout(s, svc.get_policy(s)["heartbeat_s"])

    async def _heartbeats(self) -> None:
        while True:
            interval, targets, body = await asyncio.to_thread(self._heartbeat_targets)
            for dev_id in targets:
                await self._send(svc.Outgoing(dev_id, "server.heartbeat", body))
            self._hb_now.clear()
            try:
                await asyncio.wait_for(self._hb_now.wait(), timeout=interval)
            except TimeoutError:
                pass

    def heartbeat_now(self) -> None:
        """Send server heartbeats to all online devices now (e.g. the public endpoint changed)."""
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._hb_now.set)

    def _heartbeat_targets(self) -> tuple[int, list[str], dict]:
        with session_scope(self.engine) as s:
            interval = svc.get_policy(s)["heartbeat_s"]
            ids = s.exec(select(Device.id).where(Device.online == True, Device.status.in_(("active", "lost")))).all()  # noqa: E712
            return interval, list(ids), svc.server_heartbeat_body(s)

    def _seal(self, o: svc.Outgoing) -> tuple[str, bytes] | None:
        with session_scope(self.engine) as s:
            dev = s.get(Device, o.device_id)
            if dev is None:
                return None
            seq = svc.alloc_seq(s, o.device_id)
            peer = p.PeerKeys.from_b64(dev.sign_pub, dev.box_pub)
            ttl = 3600 if o.kind == "cmd" else 600
            gen = dev.server_gen or 0  # the key generation this device trusts (key rotation)
            tag = self.tags.current(dev.id, dev.box_pub, gen=gen)  # opaque, rotating address; never the device id
            env = p.seal(self.keys.by_gen(gen), peer, p.make_message(o.kind, o.body), t=p.T_MSG, src=p.SERVER_ID,
                         dst=tag, seq=seq, ttl=ttl)
            return self.topics.down(tag), env.to_json()

    async def _send(self, o: svc.Outgoing) -> None:
        client = self.client
        if client is None:
            return
        async with self._locks[o.device_id]:
            sealed = await asyncio.to_thread(self._seal, o)
            if sealed is None:
                return
            topic, payload = sealed
            await client.publish(topic, payload, qos=1)
            log.debug("sent %s to %s", o.kind, o.device_id)
