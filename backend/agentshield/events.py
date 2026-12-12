"""In-process event bus feeding the dashboard's Server-Sent Events stream."""
from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from datetime import datetime, timezone

_lock = threading.Lock()
_subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
recent: deque = deque(maxlen=200)


class _Bus:
    def publish(self, kind: str, data: dict) -> None:
        ev = {"kind": kind, "ts": datetime.now(timezone.utc).isoformat(), **data}
        msg = json.dumps(ev, default=str)
        recent.append(ev)
        with _lock:
            subs = list(_subscribers)
        for loop, q in subs:
            try:
                loop.call_soon_threadsafe(q.put_nowait, msg)
            except RuntimeError:
                pass

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        with _lock:
            _subscribers.append((asyncio.get_running_loop(), q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with _lock:
            _subscribers[:] = [(lp, x) for lp, x in _subscribers if x is not q]


bus = _Bus()
