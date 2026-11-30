"""Opt-in live WebTunnel smoke test.

Real WebTunnel bridge lines are secrets, so this test does not ship one.  Put a
working line in ``TORV3_WEBTUNNEL_BRIDGE`` and run::

    TORV3_WEBTUNNEL_BRIDGE='webtunnel 192.0.2.10:443 <fp> url=https://.../secret' \
        python tests/live_webtunnel.py

Without the variable the test reports ``SKIP`` and exits successfully.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, ".")

from torv3 import TorClient, parse_bridge_line  # noqa: E402


def main() -> int:
    line = os.environ.get("TORV3_WEBTUNNEL_BRIDGE", "").strip()
    if not line:
        print("SKIP: set TORV3_WEBTUNNEL_BRIDGE to a webtunnel bridge line")
        return 0

    bridge = parse_bridge_line(line)
    if bridge.method != "webtunnel":
        print(f"FAIL: expected a webtunnel bridge, got {bridge.method}")
        return 1

    client = TorClient.create(bridges=[bridge])
    try:
        response = client.request(
            "https://example.com/",
            allow_clearnet=True,
            timeout=90,
        )
    finally:
        client.close()

    print(
        f"webtunnel: {response['status']} {response['url']} "
        f"({len(response['body'])} bytes)"
    )
    if response["status"] != 200 or b"Example Domain" not in response["body"]:
        print("FAIL: unexpected response")
        return 1
    print("PASS: WebTunnel bridge carried the request")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
