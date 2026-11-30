"""Regression tests for the untrusted-input bounds found by fuzzing."""

from __future__ import annotations

import base64
import gzip
import json
import struct
import tempfile
import unittest
from pathlib import Path

from torv3.directory import (
    MAX_CACHE_BYTES,
    MAX_CONSENSUS_BYTES,
    MAX_MICRODESC_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_SERVER_DESCRIPTOR_BYTES,
    DirectoryFetcher,
    _unpack_cache,
    decode_chunked,
    parse_consensus,
    parse_http_response,
    parse_microdescriptors,
    verify_server_descriptor,
)
from torv3.errors import TorDirectoryError, TorError, TorOnionError
from torv3.onion import OnionV3, parse_lspecs
from torv3.stream import parse_resolve_response

ONION_HOST = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"


class HttpParserLimitTests(unittest.TestCase):
    def test_oversized_response_is_rejected(self) -> None:
        with self.assertRaises(TorDirectoryError):
            parse_http_response(b"x" * (MAX_RESPONSE_BYTES + 1))

    def test_oversized_header_block_is_rejected(self) -> None:
        raw = b"HTTP/1.0 200 OK\r\nX: " + b"a" * 70_000 + b"\r\n\r\n"
        with self.assertRaises(TorDirectoryError):
            parse_http_response(raw)

    def test_too_many_header_lines_are_rejected(self) -> None:
        raw = b"HTTP/1.0 200 OK\r\n" + b"X: y\r\n" * 600 + b"\r\n"
        with self.assertRaises(TorDirectoryError):
            parse_http_response(raw)

    def test_oversized_chunk_is_rejected(self) -> None:
        body = f"{MAX_RESPONSE_BYTES + 1:x}".encode() + b"\r\nx"
        with self.assertRaises(TorDirectoryError):
            decode_chunked(body)


class DirectoryParserLimitTests(unittest.TestCase):
    def test_oversized_consensus_is_rejected(self) -> None:
        with self.assertRaises(TorDirectoryError):
            parse_consensus("x" * (MAX_CONSENSUS_BYTES + 1))

    def test_oversized_microdescriptors_are_rejected(self) -> None:
        with self.assertRaises(TorDirectoryError):
            parse_microdescriptors(b"x" * (MAX_MICRODESC_BYTES + 1))

    def test_oversized_server_descriptor_is_rejected(self) -> None:
        with self.assertRaises(TorDirectoryError):
            verify_server_descriptor("x" * (MAX_SERVER_DESCRIPTOR_BYTES + 1))

    def test_malformed_consensus_port_is_skipped_not_a_crash(self) -> None:
        identity = base64.b64encode(b"i" * 20).decode()
        text = (
            "network-status-version 3 microdesc\n"
            f"r relay {identity} digest 2020-01-01 00:00:00 192.0.2.1 nope 9001\n"
        )
        self.assertEqual(parse_consensus(text)["relays"], {})

    def test_gzip_cache_bomb_is_rejected(self) -> None:
        payload = gzip.compress(b"x" * (MAX_CACHE_BYTES + 1))
        self.assertIsNone(_unpack_cache(b"TORV3CACHE\n" + payload))

    def test_non_object_cache_roots_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory, "consensus")
            cache.write_text("42", encoding="utf-8")
            Path(str(cache) + ".micro").write_text("42", encoding="utf-8")
            fetcher = DirectoryFetcher(str(cache))
            self.assertEqual(fetcher._microdesc_cache, {})
            self.assertIsNone(fetcher._load_cached_consensus())

    def test_cache_version_with_wrong_shape_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory, "consensus")
            cache.write_text(
                json.dumps({"version": 2, "descriptors": []}), encoding="utf-8"
            )
            fetcher = DirectoryFetcher(str(cache))
            self.assertEqual(fetcher._microdesc_cache, {})


class OtherParserLimitTests(unittest.TestCase):
    def test_oversized_onion_descriptor_is_rejected(self) -> None:
        onion = OnionV3(ONION_HOST)
        with self.assertRaises(TorOnionError):
            onion.decrypt_descriptor(b"x" * 70_000)

    def test_too_many_link_specifiers_are_rejected(self) -> None:
        encoded = base64.b64encode(bytes([17])).decode()
        with self.assertRaises(TorOnionError):
            parse_lspecs(encoded)

    def test_too_many_resolve_answers_are_rejected(self) -> None:
        answer = bytes([0x04, 4]) + b"\x01\x02\x03\x04" + struct.pack(">I", 60)
        with self.assertRaises(TorError):
            parse_resolve_response(answer * 65)

    def test_oversized_resolve_payload_is_rejected(self) -> None:
        with self.assertRaises(TorError):
            parse_resolve_response(b"x" * (64 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
