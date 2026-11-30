"""Offline tests for optional WebTunnel bridge discovery."""

from __future__ import annotations

import json
import unittest
import urllib.error
import urllib.request

from torv3.bridge_discovery import (
    BRIDGEDB_WEBTUNNEL_URL,
    MOAT_DEFAULTS_URL,
    discover_webtunnel_bridges,
)
from torv3.errors import TorBridgeDiscoveryError

FINGERPRINT = "4C17FB532E20B2A8AC199441ECD2B0177B39E4B1"
WEBTUNNEL_LINE = (
    f"webtunnel [2001:db8::10]:443 {FINGERPRINT} "
    "url=https://bridge.example/secret ver=0.0.7"
)
SECOND_WEBTUNNEL_LINE = (
    "webtunnel 192.0.2.11:443 "
    "2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "url=https://second.example/other ver=0.0.6"
)


class FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self.body = body
        self.status = status
        self.closed = False

    def read(self, limit: int = -1) -> bytes:
        return self.body if limit < 0 else self.body[:limit]

    def close(self) -> None:
        self.closed = True


class FakeOpener:
    def __init__(self, *results) -> None:  # noqa: ANN002
        self.results = list(results)
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def __call__(self, request, timeout=0.0):  # noqa: ANN001
        self.calls.append((request, timeout))
        if not self.results:
            raise AssertionError("unexpected extra discovery request")
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


def moat_response(lines: list[str], *, transport: str = "webtunnel") -> FakeResponse:
    payload = {
        "settings": [
            {
                "bridges": {
                    "type": transport,
                    "source": "bridgedb",
                    "bridge_strings": lines,
                }
            }
        ]
    }
    return FakeResponse(json.dumps(payload).encode())


def moat_error(code: int, detail: str) -> FakeResponse:
    return FakeResponse(
        json.dumps({"errors": [{"code": code, "detail": detail}]}).encode()
    )


class MoatDiscoveryTests(unittest.TestCase):
    def test_parses_webtunnel_lines(self) -> None:
        opener = FakeOpener(moat_response([WEBTUNNEL_LINE, SECOND_WEBTUNNEL_LINE]))
        bridges = discover_webtunnel_bridges("moat", opener=opener, timeout=4)
        self.assertEqual(len(bridges), 2)
        self.assertEqual(bridges[0].method, "webtunnel")
        self.assertEqual(bridges[0].fingerprint, FINGERPRINT)
        self.assertEqual(bridges[0].webtunnel_url(), "https://bridge.example/secret")
        request, timeout = opener.calls[0]
        self.assertEqual(request.full_url, MOAT_DEFAULTS_URL)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(timeout, 4)
        self.assertIn("application/json", request.headers["Content-type"])
        self.assertEqual(
            json.loads(request.data.decode()), {"transports": ["webtunnel"]}
        )

    def test_reports_moat_error_json(self) -> None:
        opener = FakeOpener(moat_error(404, "No provided transport is available"))
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=opener)
        message = str(caught.exception)
        self.assertIn("Moat", message)
        self.assertIn("404", message)
        self.assertIn("No provided transport", message)

    def test_rejects_invalid_json(self) -> None:
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges(
                "moat", opener=FakeOpener(FakeResponse(b"not json"))
            )
        self.assertIn("invalid JSON", str(caught.exception))

    def test_rejects_empty_settings(self) -> None:
        body = json.dumps({"settings": []}).encode()
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=FakeOpener(FakeResponse(body)))
        self.assertIn("no circumvention settings", str(caught.exception))

    def test_rejects_no_webtunnel_lines(self) -> None:
        opener = FakeOpener(moat_response([WEBTUNNEL_LINE], transport="obfs4"))
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=opener)
        self.assertIn("no WebTunnel", str(caught.exception))

    def test_invalid_lines_are_counted_without_being_echoed(self) -> None:
        invalid = "webtunnel 192.0.2.1:443 url=https://bad.example/secret"
        opener = FakeOpener(moat_response([invalid]))
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=opener)
        message = str(caught.exception)
        self.assertIn("no valid WebTunnel", message)
        self.assertIn("1 invalid", message)
        self.assertNotIn("bad.example", message)

    def test_duplicate_lines_are_removed(self) -> None:
        opener = FakeOpener(
            moat_response([WEBTUNNEL_LINE, WEBTUNNEL_LINE, SECOND_WEBTUNNEL_LINE])
        )
        bridges = discover_webtunnel_bridges("moat", opener=opener)
        self.assertEqual(len(bridges), 2)


class BridgeDbDiscoveryTests(unittest.TestCase):
    def test_parses_webtunnel_lines_from_html(self) -> None:
        body = (
            "<html><body><h1>Here are your bridge lines:</h1>"
            f"<pre>{WEBTUNNEL_LINE}\n"
            f"obfs4 192.0.2.20:443 {'A' * 40} cert=x\n"
            f"{SECOND_WEBTUNNEL_LINE}\n</pre></body></html>"
        ).encode()
        opener = FakeOpener(FakeResponse(body))
        bridges = discover_webtunnel_bridges("bridgedb", opener=opener)
        self.assertEqual(len(bridges), 2)
        self.assertEqual(bridges[0].fingerprint, FINGERPRINT)
        request, _ = opener.calls[0]
        self.assertEqual(request.full_url, BRIDGEDB_WEBTUNNEL_URL)
        self.assertEqual(request.get_method(), "GET")

    def test_unescapes_html_entities(self) -> None:
        line = (
            "webtunnel 192.0.2.11:443 "
            f"{'B' * 40} url=https://second.example/other?a=1&amp;b=2"
        )
        opener = FakeOpener(FakeResponse(f"<pre>{line}</pre>".encode()))
        bridges = discover_webtunnel_bridges("bridgedb", opener=opener)
        self.assertEqual(bridges[0].webtunnel_url(), "https://second.example/other?a=1&b=2")

    def test_rejects_page_without_webtunnel_lines(self) -> None:
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges(
                "bridgedb", opener=FakeOpener(FakeResponse(b"<p>none</p>"))
            )
        self.assertIn("no WebTunnel", str(caught.exception))


class AutoDiscoveryTests(unittest.TestCase):
    def test_falls_back_to_bridgedb_when_moat_fails(self) -> None:
        html = f"<pre>{WEBTUNNEL_LINE}</pre>".encode()
        opener = FakeOpener(FakeResponse(b"unavailable", status=503), FakeResponse(html))
        bridges = discover_webtunnel_bridges("auto", opener=opener)
        self.assertEqual(len(bridges), 1)
        self.assertEqual(len(opener.calls), 2)
        self.assertEqual(opener.calls[0][0].full_url, MOAT_DEFAULTS_URL)
        self.assertEqual(opener.calls[1][0].full_url, BRIDGEDB_WEBTUNNEL_URL)

    def test_reports_both_sources_when_both_fail(self) -> None:
        opener = FakeOpener(
            FakeResponse(b"moat unavailable", status=503),
            FakeResponse(b"bridgedb unavailable", status=500),
        )
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("auto", opener=opener)
        message = str(caught.exception)
        self.assertIn("Moat", message)
        self.assertIn("BridgeDB", message)
        self.assertIn("HTTP 503", message)
        self.assertIn("HTTP 500", message)

    def test_reports_network_failure_clearly(self) -> None:
        opener = FakeOpener(urllib.error.URLError("network blocked"))
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=opener)
        self.assertIn("could not be reached", str(caught.exception))
        self.assertIn("network blocked", str(caught.exception))

    def test_rejects_oversized_responses(self) -> None:
        from torv3.bridge_discovery import MAX_RESPONSE_BYTES

        opener = FakeOpener(FakeResponse(b"x" * (MAX_RESPONSE_BYTES + 1)))
        with self.assertRaises(TorBridgeDiscoveryError) as caught:
            discover_webtunnel_bridges("moat", opener=opener)
        self.assertIn("exceeded", str(caught.exception))

    def test_rejects_bad_source_and_timeout(self) -> None:
        with self.assertRaises(TorBridgeDiscoveryError):
            discover_webtunnel_bridges("unknown", opener=FakeOpener())
        with self.assertRaises(TorBridgeDiscoveryError):
            discover_webtunnel_bridges("moat", timeout=0, opener=FakeOpener())


if __name__ == "__main__":
    unittest.main()
