"""Concurrent batch fetching with per-request results."""

from __future__ import annotations

import asyncio
import threading
import unittest

from torv3.client import TorClient


class BatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TorClient(cache_file=None)
        self.client.relays = {"relay": object()}  # type: ignore[dict-item]

    def test_results_follow_the_input_order(self) -> None:
        def request(url: str, **kwargs) -> dict:  # noqa: ANN003
            return {"status": 200, "headers": {}, "body": url.encode(), "url": url}

        self.client.request = request  # type: ignore[assignment]
        urls = [f"http://a.onion/{index}" for index in range(5)]
        results = self.client.fetch_many(urls, workers=3)
        self.assertEqual([item["url"] for item in results], urls)
        self.assertTrue(all(item["error"] is None for item in results))
        self.assertEqual(b"".join(item["response"]["body"] for item in results),
                         b"".join(url.encode() for url in urls))

    def test_one_failure_does_not_abort_the_batch(self) -> None:
        def request(url: str, **kwargs) -> dict:  # noqa: ANN003
            if "bad" in url:
                raise RuntimeError("boom")
            return {"status": 200, "headers": {}, "body": b"ok", "url": url}

        self.client.request = request  # type: ignore[assignment]
        results = self.client.fetch_many(
            ["http://a.onion/bad", "http://a.onion/good"], workers=2
        )
        self.assertEqual(results[0]["error"], "boom")
        self.assertIsNone(results[0]["response"])
        self.assertEqual(results[1]["response"]["status"], 200)
        self.assertIsNone(results[1]["error"])

    def test_bootstrap_runs_once_before_the_workers(self) -> None:
        self.client.relays = {}
        calls: list[str] = []

        def bootstrap() -> None:
            calls.append("bootstrap")
            self.client.relays = {"relay": object()}  # type: ignore[dict-item]

        self.client._bootstrap_phase = bootstrap  # type: ignore[assignment]
        self.client.request = lambda url, **kwargs: {"url": url, "status": 200}  # type: ignore[assignment]
        self.client.fetch_many(["http://a.onion/1", "http://a.onion/2"], workers=2)
        self.assertEqual(calls, ["bootstrap"])

    def test_empty_batch(self) -> None:
        self.assertEqual(self.client.fetch_many([]), [])

    def test_request_kwargs_are_forwarded(self) -> None:
        seen: list[dict] = []

        def request(url: str, **kwargs) -> dict:  # noqa: ANN003
            seen.append(kwargs)
            return {"url": url, "status": 200}

        self.client.request = request  # type: ignore[assignment]
        self.client.fetch_many(["http://a.onion/1"], allow_clearnet=True, timeout=7.0)
        self.assertEqual(seen[0], {"allow_clearnet": True, "timeout": 7.0})

    def test_async_wrapper(self) -> None:
        self.client.request = lambda url, **kwargs: {"url": url, "status": 200}  # type: ignore[assignment]
        results = asyncio.run(
            self.client.fetch_many_async(["http://a.onion/1", "http://a.onion/2"], workers=2)
        )
        self.assertEqual([item["response"]["status"] for item in results], [200, 200])

    def test_workers_run_concurrently(self) -> None:
        barrier = threading.Barrier(2, timeout=5)

        def request(url: str, **kwargs) -> dict:  # noqa: ANN003
            barrier.wait()  # both workers must be inside the request at once
            return {"url": url, "status": 200}

        self.client.request = request  # type: ignore[assignment]
        results = self.client.fetch_many(
            ["http://a.onion/1", "http://a.onion/2"], workers=2
        )
        self.assertTrue(all(item["error"] is None for item in results))


if __name__ == "__main__":
    unittest.main()
