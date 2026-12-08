"""Шина логов: история по каналу + живые подписчики (SSE)."""
from __future__ import annotations

import asyncio
from collections import defaultdict, deque

MAX_HISTORY = 4000


class LogBus:
    def __init__(self) -> None:
        self._history: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=MAX_HISTORY))
        self._subs: dict[str, list[asyncio.Queue]] = defaultdict(list)

    def publish(self, channel: str, line: str) -> None:
        self._history[channel].append(line)
        for queue in list(self._subs.get(channel, [])):
            try:
                queue.put_nowait(line)
            except asyncio.QueueFull:  # pragma: no cover
                pass

    def history(self, channel: str) -> list[str]:
        return list(self._history.get(channel, []))

    def subscribe(self, channel: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subs[channel].append(queue)
        return queue

    def unsubscribe(self, channel: str, queue: asyncio.Queue) -> None:
        if queue in self._subs.get(channel, []):
            self._subs[channel].remove(queue)

    def drop(self, channel: str) -> None:
        self._history.pop(channel, None)
        for queue in self._subs.pop(channel, []):
            queue.put_nowait("__closed__")


bus = LogBus()
