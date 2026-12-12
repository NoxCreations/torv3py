"""Reusable circuits, keyed by an isolation string.

Building a 3-hop circuit costs seconds (tens of seconds for an onion service),
and :class:`~torv3.circuit.Circuit` already multiplexes streams, so a request
does not need a fresh circuit every time.  A pool keyed by an isolation string
gives both: requests that must not be linkable to each other get different
keys and therefore different circuits, while repeated work against one target
reuses a single circuit.

Keys are opaque strings chosen by the caller; :class:`~torv3.client.TorClient`
derives them from scheme/host/port by default and accepts an explicit
``isolation_key`` on every entry point.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from .circuit import Circuit
from .errors import TorError


class Channel:
    """One reusable circuit, optionally bound to an onion service."""

    def __init__(self, circuit: Circuit, onion: Any = None) -> None:
        self.circuit = circuit
        self.onion = onion
        self.key = ""
        self.created = time.monotonic()
        self.last_used = self.created
        self.busy = False

    def close(self) -> None:
        self.circuit.close()


class CircuitPool:
    """Circuit cache keyed by isolation string.

    A channel is handed out at most once at a time (``busy``), so two callers
    sharing a key never write to the same stream, and circuits that are closed,
    too old or idle for longer than *idle_timeout* are destroyed rather than
    reused.
    """

    def __init__(
        self,
        *,
        idle_timeout: float = 120.0,
        max_age: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.idle_timeout = idle_timeout
        self.max_age = max_age
        self._clock = clock
        self._channels: dict[str, list[Channel]] = {}
        self._lock = threading.RLock()
        self.builds = 0
        self.reuses = 0
        self.evictions = 0

    def __len__(self) -> int:
        with self._lock:
            return sum(len(entries) for entries in self._channels.values())

    def acquire(self, key: str, factory: Callable[[], Channel]) -> Channel:
        """Return an idle channel for *key*, or build one with *factory*."""
        stale: list[Channel] = []
        ready: Channel | None = None
        with self._lock:
            entries = self._channels.setdefault(key, [])
            for channel in list(entries):
                if channel.busy:
                    continue
                if self._stale(channel):
                    entries.remove(channel)
                    stale.append(channel)
                    continue
                channel.busy = True
                channel.last_used = self._clock()
                self.reuses += 1
                ready = channel
                break
        self._close_all(stale)
        if ready is not None:
            return ready

        channel = factory()
        channel.key = key
        channel.busy = True
        channel.created = channel.last_used = self._clock()
        with self._lock:
            self._channels.setdefault(key, []).append(channel)
            self.builds += 1
        return channel

    def release(self, channel: Channel) -> None:
        """Mark *channel* idle again so the next acquire can reuse it."""
        if channel.circuit.closed:
            self.discard(channel)
            return
        with self._lock:
            channel.busy = False
            channel.last_used = self._clock()

    def discard(self, channel: Channel) -> None:
        """Close *channel* and forget it (its circuit is broken or unusable)."""
        with self._lock:
            if channel.key:
                self._remove(channel.key, channel)
            self.evictions += 1
        self._close_all([channel])

    def close(self) -> None:
        with self._lock:
            channels = [channel for entries in self._channels.values() for channel in entries]
            self._channels.clear()
        self._close_all(channels)

    def stats(self) -> dict[str, int]:
        with self._lock:
            open_channels = sum(len(entries) for entries in self._channels.values())
        return {
            "builds": self.builds,
            "reuses": self.reuses,
            "evictions": self.evictions,
            "open": open_channels,
        }

    def _remove(self, key: str, channel: Channel) -> None:
        entries = self._channels.get(key)
        if not entries:
            return
        try:
            entries.remove(channel)
        except ValueError:
            return
        if not entries:
            self._channels.pop(key, None)

    def _stale(self, channel: Channel) -> bool:
        now = self._clock()
        return (
            channel.circuit.closed
            or now - channel.created > self.max_age
            or now - channel.last_used > self.idle_timeout
        )

    @staticmethod
    def _close_all(channels: list[Channel]) -> None:
        for channel in channels:
            try:
                channel.close()
            except TorError:
                pass
