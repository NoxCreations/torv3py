"""Opt-in live check: discover a WebTunnel bridge, then fetch example.com.

This script is deliberately not part of ``unittest discover``.  Run it manually
after opting in::

    TORV3_LIVE_WEBTUNNEL_DISCOVERY=1 \
        python tests/live_webtunnel_discovery.py

``TORV3_BRIDGE_DISCOVERY_SOURCE`` may be ``auto`` (default), ``moat`` or
``bridgedb``.  The script prints ``SKIP`` and exits successfully when bridge
discovery or the Tor/bridge network is unavailable.  It never prints or stores
a bridge line; the consensus/bridge cache is temporary.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, ".")

from torv3 import TorClient, discover_webtunnel_bridges  # noqa: E402
from torv3.errors import TorBridgeDiscoveryError, TorError  # noqa: E402

EXPECTED_MARKER = b"Example Domain"


def _skip(message: str) -> int:
    print(f"SKIP: {message}")
    return 0


def main() -> int:
    if not os.environ.get("TORV3_LIVE_WEBTUNNEL_DISCOVERY", "").strip():
        return _skip("set TORV3_LIVE_WEBTUNNEL_DISCOVERY=1 to run")

    source = os.environ.get("TORV3_BRIDGE_DISCOVERY_SOURCE", "auto").strip() or "auto"
    if source not in ("auto", "moat", "bridgedb"):
        print(f"FAIL: unknown TORV3_BRIDGE_DISCOVERY_SOURCE={source!r}")
        return 1

    try:
        bridges = discover_webtunnel_bridges(source, timeout=20)
    except TorBridgeDiscoveryError as exc:
        # Offline/blocked runners, and a distributor with no usable lines, are
        # an expected environment skip for this live test.
        return _skip(f"WebTunnel discovery unavailable: {exc}")

    if not bridges:
        return _skip("bridge discovery returned no WebTunnel bridges")

    print(f"discovered {len(bridges)} WebTunnel bridge(s) via {source}")
    completed = False
    last_failure: str | None = None

    with tempfile.TemporaryDirectory(prefix="torv3-live-webtunnel-") as cache_dir:
        cache_file = os.path.join(cache_dir, "consensus.json")
        for number, bridge in enumerate(bridges, 1):
            # Do not print bridge.endpoint/url: discovered lines are sensitive.
            print(f"trying discovered bridge {number}/{len(bridges)}")
            client = None
            try:
                client = TorClient.create(
                    cache_file=cache_file,
                    bridges=[bridge],
                )
                response = client.request(
                    "https://example.com/",
                    allow_clearnet=True,
                    timeout=90,
                )
            except (TorError, TimeoutError, OSError) as exc:
                last_failure = f"{type(exc).__name__}: {exc}"
                print(f"bridge {number} could not be used: {last_failure}")
                continue
            finally:
                if client is not None:
                    client.close()

            completed = True
            status = response.get("status")
            body = response.get("body", b"")
            print(f"bridge {number}: HTTP {status} ({len(body)} bytes)")
            if status == 200 and EXPECTED_MARKER in body:
                print("PASS: discovered WebTunnel bridge carried example.com")
                return 0
            last_failure = f"unexpected HTTP response {status}"

    if completed:
        print(f"FAIL: no discovered bridge returned example.com ({last_failure})")
        return 1
    return _skip(f"no discovered WebTunnel bridge was reachable ({last_failure})")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
