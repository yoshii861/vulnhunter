"""WebSocket event bus — live scan feed broadcasting.

A single in-process hub fans scan log lines and finding events out to every
connected dashboard client.
"""
import asyncio
import json
from typing import Set

from fastapi import WebSocket


class EventHub:
    def __init__(self):
        self._clients: Set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)

    async def disconnect(self, ws: WebSocket):
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, event: dict):
        msg = json.dumps(event)
        dead = []
        async with self._lock:
            targets = list(self._clients)
        for ws in targets:
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._clients.discard(ws)

    async def log(self, scan_id, line, level="info"):
        await self.broadcast({"type": "log", "scan_id": scan_id, "line": line, "level": level})

    async def finding(self, scan_id, finding):
        await self.broadcast({"type": "finding", "scan_id": scan_id, "finding": finding})

    async def status(self, scan_id, status, extra=None):
        ev = {"type": "status", "scan_id": scan_id, "status": status}
        if extra:
            ev.update(extra)
        await self.broadcast(ev)


hub = EventHub()
