"""Offline tests for circuit pooling and isolation keys."""

from __future__ import annotations

import unittest

from torv3.pool import Channel, CircuitPool


class FakeCircuit:
    def __init__(self) -> None:
        self.closed = False
        self.close_calls = 0

    def close(self) -> None:
        self.closed = True
        self.close_calls += 1


class CircuitPoolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1000.0
        self.pool = CircuitPool(clock=lambda: self.now, idle_timeout=10.0, max_age=60.0)
        self.builds = 0

    def factory(self) -> Channel:
        self.builds += 1
        return Channel(FakeCircuit())

    def test_reuses_a_released_channel(self) -> None:
        first = self.pool.acquire("k", self.factory)
        self.pool.release(first)
        second = self.pool.acquire("k", self.factory)
        self.assertIs(second, first)
        self.assertEqual(self.builds, 1)
        self.assertEqual(self.pool.stats()["reuses"], 1)

    def test_different_keys_never_share_a_circuit(self) -> None:
        first = self.pool.acquire("a", self.factory)
        self.pool.release(first)
        second = self.pool.acquire("b", self.factory)
        self.assertIsNot(first, second)
        self.assertIsNot(first.circuit, second.circuit)
        self.assertEqual(self.builds, 2)

    def test_busy_channel_is_not_handed_out_twice(self) -> None:
        first = self.pool.acquire("k", self.factory)
        second = self.pool.acquire("k", self.factory)
        self.assertIsNot(first, second)
        self.assertEqual(self.builds, 2)

    def test_idle_channel_is_destroyed(self) -> None:
        first = self.pool.acquire("k", self.factory)
        self.pool.release(first)
        self.now += 11
        second = self.pool.acquire("k", self.factory)
        self.assertIsNot(first, second)
        self.assertTrue(first.circuit.closed)
        self.assertEqual(self.builds, 2)

    def test_channel_older_than_max_age_is_destroyed(self) -> None:
        first = self.pool.acquire("k", self.factory)
        self.pool.release(first)
        self.now += 61
        second = self.pool.acquire("k", self.factory)
        self.assertIsNot(first, second)
        self.assertTrue(first.circuit.closed)

    def test_manually_closed_circuit_is_replaced(self) -> None:
        first = self.pool.acquire("k", self.factory)
        first.circuit.closed = True
        self.pool.release(first)
        second = self.pool.acquire("k", self.factory)
        self.assertIsNot(first, second)

    def test_discard_closes_and_forgets(self) -> None:
        channel = self.pool.acquire("k", self.factory)
        self.pool.discard(channel)
        self.assertTrue(channel.circuit.closed)
        self.assertEqual(len(self.pool), 0)
        self.assertEqual(self.pool.stats()["evictions"], 1)

    def test_close_closes_every_channel(self) -> None:
        channels = [self.pool.acquire(f"k{index}", self.factory) for index in range(3)]
        self.pool.close()
        self.assertTrue(all(channel.circuit.closed for channel in channels))
        self.assertEqual(len(self.pool), 0)

    def test_stats_counts_builds_and_reuses(self) -> None:
        channel = self.pool.acquire("k", self.factory)
        self.pool.release(channel)
        self.pool.acquire("k", self.factory)
        self.assertEqual(
            self.pool.stats(),
            {"builds": 1, "reuses": 1, "evictions": 0, "open": 1},
        )


class ClientIsolationTests(unittest.TestCase):
    """The default key is per destination; an explicit key overrides it."""

    def setUp(self) -> None:
        from torv3.client import TorClient

        self.client = TorClient(cache_file=None)

    def test_default_key_is_per_scheme_host_and_port(self) -> None:
        key = self.client._isolation(None, "clearnet", "Example.com", 443)
        self.assertEqual(key, "clearnet://Example.com:443")

    def test_explicit_key_is_used_verbatim(self) -> None:
        self.assertEqual(self.client._isolation("job-1", "clearnet", "a", 80), "job-1")

    def test_empty_key_always_builds_a_fresh_circuit(self) -> None:
        first = self.client._isolation("", "clearnet", "a", 80)
        second = self.client._isolation("", "clearnet", "a", 80)
        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("fresh:"))

    def test_pool_can_be_disabled(self) -> None:
        from torv3.client import TorClient

        client = TorClient(cache_file=None, reuse_circuits=False)
        self.assertIsNone(client.pool)
        self.assertFalse(client.keep_alive)


if __name__ == "__main__":
    unittest.main()
