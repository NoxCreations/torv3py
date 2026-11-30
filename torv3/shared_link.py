"""Route link cells to several circuits that share one bridge connection.

A Tor link carries cells for every circuit multiplexed on it.  ``Circuit``
reads from its ``link`` directly, so several circuits can only share a
``LinkSession`` when a reader routes each circuit-addressed cell to the right
circuit.  ``SharedLink`` is that router; each circuit gets a lightweight view
with the same ``send_cell`` / ``read_cell`` / ``close`` surface.
"""

from __future__ import annotations

import threading
import time
from collections import deque

from .cells import Cell
from .errors import TorConnectionError


class SharedLinkCircuit:
    """One circuit's view of a :class:`SharedLink`."""

    def __init__(self, owner: "SharedLink", circuit_id: int) -> None:
        self.owner = owner
        self.circuit_id = circuit_id
        self.circuit_id_width = owner.circuit_id_width
        self._cond = threading.Condition()
        self._cells: deque[Cell] = deque()
        self._closed = False
        self._error: BaseException | None = None

    def read_cell(self, timeout: float = 15.0) -> Cell:
        deadline = time.monotonic() + max(0.1, timeout)
        with self._cond:
            while not self._cells:
                if self._error is not None:
                    raise TorConnectionError(
                        f"Bridge link failed: {self._error}"
                    ) from self._error
                if self._closed:
                    raise TorConnectionError("Bridge link circuit is closed")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out reading cell data")
                self._cond.wait(remaining)
            return self._cells.popleft()

    def send_cell(self, cell: Cell) -> None:
        self.owner.send_cell(cell)

    def close(self) -> None:
        self.owner._unregister(self)

    def _push(self, cell: Cell) -> None:
        with self._cond:
            if not self._closed:
                self._cells.append(cell)
                self._cond.notify()

    def _fail(self, exc: BaseException) -> None:
        with self._cond:
            if self._error is None:
                self._error = exc
            self._closed = True
            self._cond.notify_all()


class SharedLink:
    """A link reader shared by any number of circuits."""

    def __init__(self, link) -> None:
        self.link = link
        self.circuit_id_width = getattr(link, "circ_id_width", 2)
        self._lock = threading.RLock()
        self._views: dict[int, SharedLinkCircuit] = {}
        self._closed = False
        self._error: BaseException | None = None
        self._reader = threading.Thread(
            target=self._read_loop, name="torv3-shared-link", daemon=True
        )
        self._reader.start()

    def circuit(self, circuit_id: int) -> SharedLinkCircuit:
        with self._lock:
            if self._closed:
                raise TorConnectionError("Bridge link is closed")
            view = self._views.get(circuit_id)
            if view is None:
                view = SharedLinkCircuit(self, circuit_id)
                self._views[circuit_id] = view
            return view

    def _unregister(self, view: SharedLinkCircuit) -> None:
        with self._lock:
            if self._views.get(view.circuit_id) is view:
                del self._views[view.circuit_id]
        view._fail(TorConnectionError("Bridge link circuit is closed"))

    def send_cell(self, cell: Cell) -> None:
        with self._lock:
            if self._closed:
                raise TorConnectionError("Bridge link is closed")
            self.link.send_cell(cell)

    def _read_loop(self) -> None:
        try:
            read_cell = getattr(self.link, "read_cell", None)
            if read_cell is None:
                # Small test doubles only implement negotiation/send_cell.
                while True:
                    with self._lock:
                        if self._closed:
                            return
                    time.sleep(0.05)
            while True:
                with self._lock:
                    if self._closed:
                        return
                try:
                    cell = read_cell(5.0)
                except TimeoutError:
                    continue
                circuit_id = cell.circuit_id
                if circuit_id == 0:
                    # Link-level VERSIONS/NETINFO/CERTS and padding.
                    continue
                with self._lock:
                    view = self._views.get(circuit_id)
                if view is not None:
                    view._push(cell)
        except BaseException as exc:  # noqa: BLE001 - link failure boundary
            self._fail(exc)

    def _fail(self, exc: BaseException) -> None:
        with self._lock:
            if self._error is None:
                self._error = exc
            self._closed = True
            views = list(self._views.values())
            self._views.clear()
        for view in views:
            view._fail(exc)
        closer = getattr(self.link, "close", None)
        if closer is not None:
            try:
                closer()
            except (OSError, AttributeError):
                pass

    def close(self) -> None:
        self._fail(TorConnectionError("Bridge link is closed"))
