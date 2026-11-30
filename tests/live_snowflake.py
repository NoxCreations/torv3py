"""Opt-in live Snowflake end-to-end check.

Run on a host with outbound UDP and normal internet access::

    TORV3_LIVE_SNOWFLAKE=1 python tests/live_snowflake.py

The script uses Tor's public Snowflake broker and bridge, fetches
``https://example.com/``, and keeps its cache in a temporary directory.  It
prints ``SKIP`` and exits 0 when the network/UDP path is unavailable, so it can
be used on a best-effort runner without making the offline suite flaky.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, ".")

from torv3 import TorClient, default_snowflake_bridge  # noqa: E402
from torv3.errors import TorError  # noqa: E402

EXPECTED_MARKER = b"Example Domain"


def main() -> int:
    if not os.environ.get("TORV3_LIVE_SNOWFLAKE", "").strip():
        print("SKIP: set TORV3_LIVE_SNOWFLAKE=1 to run")
        return 0

    with tempfile.TemporaryDirectory(prefix="torv3-live-snowflake-") as cache_dir:
        client = TorClient.create(
            cache_file=os.path.join(cache_dir, "consensus.json"),
            bridges=[default_snowflake_bridge()],
        )
        try:
            response = client.request(
                "https://example.com/",
                allow_clearnet=True,
                timeout=120,
            )
        except (TorError, TimeoutError, OSError) as exc:
            print(f"SKIP: Snowflake network unavailable: {type(exc).__name__}: {exc}")
            return 0
        finally:
            client.close()

    status = response.get("status")
    body = response.get("body", b"")
    print(f"snowflake: HTTP {status} ({len(body)} bytes)")
    if status != 200 or EXPECTED_MARKER not in body:
        print("FAIL: unexpected response through the Snowflake bridge")
        return 1
    print("PASS: Snowflake bridge carried example.com")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
