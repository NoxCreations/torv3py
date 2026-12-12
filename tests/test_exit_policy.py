"""Exit-policy selection, RELAY_END reasons and exit retry."""

from __future__ import annotations

import hashlib
import unittest
from types import SimpleNamespace

from torv3.client import TorClient
from torv3.directory import RelayInfo, parse_exit_summary, parse_port_list
from torv3.errors import TorConnectionError, TorError, TorStreamError
from torv3.pool import Channel
from torv3.stream import (
    REASON_CONNECTREFUSED,
    REASON_DESTROY,
    REASON_DONE,
    REASON_EXITPOLICY,
    REASON_NOTDIRECTORY,
    REASON_RESOLVEFAILED,
    REASON_TIMEOUT,
    is_retryable,
)


def relay(
    nickname: str,
    *,
    policy: str | None = None,
    ipv6_policy: str | None = None,
    flags: tuple[str, ...] = ("Exit", "Fast", "Running"),
) -> RelayInfo:
    fingerprint = hashlib.sha1(nickname.encode()).hexdigest().upper()
    return RelayInfo(
        nickname=nickname,
        fingerprint=fingerprint,
        identity_digest=bytes.fromhex(fingerprint),
        address="192.0.2.1",
        or_port=9001,
        dir_port=0,
        flags=list(flags),
        exit_summary=policy,
        ipv6_exit_summary=ipv6_policy,
    )


class PolicyParsingTests(unittest.TestCase):
    def test_port_lists(self) -> None:
        self.assertEqual(parse_port_list("80"), [(80, 80)])
        self.assertEqual(parse_port_list("80,443"), [(80, 80), (443, 443)])
        self.assertEqual(parse_port_list("1-1024,8080"), [(1, 1024), (8080, 8080)])
        self.assertEqual(parse_port_list("*"), [(1, 65535)])
        self.assertEqual(parse_port_list("junk,,"), [])

    def test_summary(self) -> None:
        self.assertEqual(parse_exit_summary("accept 80,443"), ("accept", [(80, 80), (443, 443)]))
        self.assertEqual(parse_exit_summary("reject 1-65535"), ("reject", [(1, 65535)]))
        self.assertIsNone(parse_exit_summary(None))
        self.assertIsNone(parse_exit_summary("maybe 80"))


class AcceptsPortTests(unittest.TestCase):
    def test_accept_summary(self) -> None:
        node = relay("a", policy="accept 80,443")
        self.assertTrue(node.accepts_port(80))
        self.assertTrue(node.accepts_port(443))
        self.assertFalse(node.accepts_port(8080))

    def test_reject_summary(self) -> None:
        node = relay("a", policy="reject 1-1024")
        self.assertFalse(node.accepts_port(80))
        self.assertTrue(node.accepts_port(8080))

    def test_missing_ipv4_summary_is_unknown(self) -> None:
        self.assertIsNone(relay("a").accepts_port(80))

    def test_missing_ipv6_summary_rejects_ipv6(self) -> None:
        # dir-spec: a missing "p6" line means "p6 reject 1-65535".
        self.assertFalse(relay("a", policy="accept 80").accepts_port(80, ipv6=True))

    def test_ipv6_summary(self) -> None:
        node = relay("a", policy="accept 80", ipv6_policy="accept 443")
        self.assertTrue(node.accepts_port(443, ipv6=True))
        self.assertFalse(node.accepts_port(80, ipv6=True))


class PickExitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TorClient(cache_file=None)

    def install(self, *relays: RelayInfo) -> None:
        self.client.relays = {node.fingerprint: node for node in relays}

    def test_prefers_a_policy_that_accepts_the_port(self) -> None:
        http = relay("http", policy="accept 80")
        tls = relay("tls", policy="accept 443")
        self.install(http, tls)
        for _ in range(10):
            self.assertEqual(self.client.pick_exit("example.com", 80).nickname, "http")
            self.assertEqual(self.client.pick_exit("example.com", 443).nickname, "tls")

    def test_exclusions_are_honoured(self) -> None:
        first = relay("first", policy="accept 80")
        second = relay("second", policy="accept 80")
        self.install(first, second)
        chosen = self.client.pick_exit("example.com", 80, (first.fingerprint,))
        self.assertEqual(chosen.nickname, "second")

    def test_no_exit_left_raises(self) -> None:
        node = relay("only", policy="accept 80")
        self.install(node)
        with self.assertRaises(TorError):
            self.client.pick_exit("example.com", 80, (node.fingerprint,))

    def test_known_policy_beats_unknown_summary(self) -> None:
        self.install(relay("old", policy=None), relay("new", policy="accept 80"))
        for _ in range(10):
            self.assertEqual(self.client.pick_exit("example.com", 80).nickname, "new")

    def test_unknown_summary_falls_back_for_ipv4(self) -> None:
        node = relay("old", policy=None)
        self.install(node)
        self.assertIs(self.client.pick_exit("example.com", 80), node)

    def test_ipv6_needs_an_advertising_exit(self) -> None:
        v4_only = relay("v4", policy="accept 80")
        self.install(v4_only)
        with self.assertRaises(TorError):
            self.client.pick_exit("2001:db8::1", 80)

        v6 = relay("v6", policy="accept 80", ipv6_policy="accept 80")
        self.install(v4_only, v6)
        for _ in range(10):
            self.assertEqual(self.client.pick_exit("2001:db8::1", 80).nickname, "v6")

    def test_ipv6_summary_can_exclude_a_port(self) -> None:
        node = relay("v6", policy="accept 80", ipv6_policy="accept 443")
        self.install(node)
        with self.assertRaises(TorError):
            self.client.pick_exit("2001:db8::1", 80)


class FakeCircuit:
    def __init__(self, nickname: str, reason: int | None) -> None:
        self.hops = [
            SimpleNamespace(nickname=nickname, fingerprint=f"{nickname}-fp")
        ]
        self.reason = reason
        self.closed = False
        self.closed_streams: list[int] = []

    def begin_stream(self, host, port, timeout=15.0):  # noqa: ANN001, ANN201
        if self.reason is not None:
            raise TorStreamError("refused", self.reason)
        return 7

    def close_stream(self, stream_id: int) -> None:
        self.closed_streams.append(stream_id)

    def close(self) -> None:
        self.closed = True


class ConnectRetryTests(unittest.TestCase):
    def make_client(self, reasons: list[int | None], attempts: int = 3) -> TorClient:
        client = TorClient(cache_file=None, exit_attempts=attempts)
        client.bootstrap = lambda force=False, ttl=3600: client  # noqa: ARG005
        client.relays = {}
        self.calls: list[tuple[str, ...]] = []

        def builder(host, port, exclude=()):  # noqa: ANN001, ANN202
            self.calls.append(tuple(exclude))
            index = len(self.calls) - 1
            reason = reasons[index] if index < len(reasons) else None
            return Channel(FakeCircuit(f"exit{index + 1}", reason))

        client._build_exit_channel = builder
        return client

    def test_retryable_failures_try_the_next_exit(self) -> None:
        client = self.make_client([REASON_CONNECTREFUSED, REASON_TIMEOUT, None])
        sock = client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        sock.close()
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.calls[0], ())
        self.assertEqual(self.calls[1], ("exit1-fp",))
        self.assertEqual(self.calls[2], ("exit1-fp", "exit2-fp"))
        self.assertEqual([note["exit"] for note in client.retry_notes], ["exit1", "exit2"])

    def test_fatal_reason_is_not_retried(self) -> None:
        client = self.make_client([REASON_RESOLVEFAILED, None])
        with self.assertRaises(TorStreamError):
            client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(client.retry_notes, [])

    def test_attempts_are_bounded(self) -> None:
        client = self.make_client([REASON_TIMEOUT] * 5, attempts=2)
        with self.assertRaises(TorStreamError):
            client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        self.assertEqual(len(self.calls), 2)

    def test_single_attempt_when_configured(self) -> None:
        client = self.make_client([REASON_CONNECTREFUSED, None], attempts=1)
        with self.assertRaises(TorStreamError):
            client.connect("example.com", 80, allow_clearnet=True, timeout=5.0)
        self.assertEqual(len(self.calls), 1)


class BuildFailoverTests(unittest.TestCase):
    """A relay whose ORPort refuses the build is replaced, not retried."""

    def make_client(self, *relays: RelayInfo) -> TorClient:
        client = TorClient(cache_file=None, guard_file=None, exit_attempts=3)
        client.relays = {item.fingerprint: item for item in relays}
        client._retry_delay = lambda attempt: 0.0  # noqa: ARG005
        return client

    def test_failed_entry_is_replaced_by_another_guard(self) -> None:
        guards = [
            relay(f"guard{index}", flags=("Guard", "Fast", "Running"))
            for index in range(2)
        ]
        exits = [relay("exit1", policy="accept 80"), relay("exit2", policy="accept 80")]
        client = self.make_client(*guards, *exits)
        attempted: list[list[str]] = []

        def build(hops):  # noqa: ANN001, ANN202
            attempted.append([hop.nickname for hop in hops])
            if len(attempted) == 1:
                error = TorConnectionError("[Errno 111] Connection refused")
                error.failed_relay = hops[0]
                raise error
            return SimpleNamespace(hops=hops, closed=False)

        client.build_circuit = build
        circuit = client._build_circuit_to(exits[0])
        self.assertEqual(len(attempted), 2)
        self.assertNotEqual(attempted[0][0], attempted[1][0])
        self.assertEqual(circuit.hops[-1], exits[0])

    def test_refused_exit_is_replaced_instead_of_rebuilt(self) -> None:
        guards = [
            relay(f"guard{index}", flags=("Guard", "Fast", "Running"))
            for index in range(3)
        ]
        client = self.make_client(
            *guards,
            relay("exit1", policy="accept 80"),
            relay("exit2", policy="accept 80"),
        )
        tried: list[str] = []

        def build(hops):  # noqa: ANN001, ANN202
            tried.append(hops[-1].fingerprint)
            if len(tried) == 1:
                error = TorConnectionError("[Errno 111] Connection refused")
                error.failed_relay = hops[-1]
                raise error
            return SimpleNamespace(hops=hops, closed=False)

        client.build_circuit = build
        channel = client._build_exit_channel("example.com", 80)
        self.assertEqual(len(tried), 2)
        self.assertNotEqual(tried[0], tried[1])
        self.assertEqual(channel.circuit.hops[-1].fingerprint, tried[1])


class ReasonTableTests(unittest.TestCase):
    def test_values_match_tor_spec(self) -> None:
        self.assertEqual(REASON_EXITPOLICY, 4)
        self.assertEqual(REASON_DESTROY, 5)
        self.assertEqual(REASON_DONE, 6)
        self.assertEqual(REASON_TIMEOUT, 7)
        self.assertEqual(REASON_NOTDIRECTORY, 14)

    def test_retry_classification(self) -> None:
        for reason in (REASON_TIMEOUT, REASON_CONNECTREFUSED):
            self.assertTrue(is_retryable(reason))
        for reason in (REASON_EXITPOLICY, REASON_RESOLVEFAILED, REASON_NOTDIRECTORY, REASON_DONE):
            self.assertFalse(is_retryable(reason))


if __name__ == "__main__":
    unittest.main()
