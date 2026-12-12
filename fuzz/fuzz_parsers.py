"""Atheris coverage-guided fuzzing for torv3's untrusted-input parsers.

Run with Atheris:

    python fuzz/fuzz_parsers.py -max_total_time=60

Without Atheris, ``--smoke`` runs a small deterministic corpus.  The harness
also fuzzes the consensus and microdescriptor cache loaders by writing bounded
payloads to a private temporary file; it never contacts the Tor network.
"""

from __future__ import annotations

import binascii
import contextlib
import os
import sys
import tempfile
import zlib

try:
    import atheris
except ImportError:  # pragma: no cover - the smoke path runs without it
    atheris = None  # type: ignore[assignment]

# Instrument the parser modules while they are imported; a bare call only
# creates the context manager and leaves the fuzzer blind to coverage.
_instrument = (
    atheris.instrument_imports()
    if atheris is not None
    else contextlib.nullcontext()
)
with _instrument:  # pragma: no cover - the smoke path skips instrumentation
    from torv3.directory import (
        AUTHORITY_FINGERPRINTS,
        AuthorityCert,
        DirectoryFetcher,
        decode_chunked,
        parse_consensus,
        parse_http_response,
        parse_microdescriptors,
        verify_consensus,
        verify_server_descriptor,
    )
    from torv3.errors import TorError
    from torv3.onion import OnionV3, parse_intro_points, parse_lspecs
    from torv3.stream import parse_resolve_response

_ONION_HOST = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
_CACHE_DIR = tempfile.mkdtemp(prefix="torv3-fuzz-")
_CACHE_FILE = os.path.join(_CACHE_DIR, "consensus.json")
_MICRO_FILE = _CACHE_FILE + ".micro"

# Parser exceptions are the expected outcome for malformed input.  Anything
# else is a crash/hang that the fuzzer should report.
_EXPECTED = (TorError, ValueError, TypeError, KeyError, UnicodeError, zlib.error, binascii.Error)


def _http(payload: bytes) -> None:
    parse_http_response(payload)


def _chunked(payload: bytes) -> None:
    decode_chunked(payload)


def _consensus(payload: bytes) -> None:
    text = payload.decode("latin-1")
    parse_consensus(text)
    verify_consensus(text, {})


def _microdescriptors(payload: bytes) -> None:
    parse_microdescriptors(payload)


def _server_descriptor(payload: bytes) -> None:
    verify_server_descriptor(payload.decode("latin-1"))


def _certificate(payload: bytes) -> None:
    AuthorityCert.parse(
        payload.decode("latin-1"), list(AUTHORITY_FINGERPRINTS.values())
    )


def _intro(payload: bytes) -> None:
    parse_intro_points(payload.decode("latin-1"))
    parse_lspecs(payload.decode("latin-1"))


def _onion_descriptor(payload: bytes) -> None:
    OnionV3(_ONION_HOST).decrypt_descriptor(payload)


def _resolve(payload: bytes) -> None:
    parse_resolve_response(payload)


def _cache(payload: bytes) -> None:
    with open(_CACHE_FILE, "wb") as handle:
        handle.write(payload)
    with open(_MICRO_FILE, "wb") as handle:
        handle.write(payload)
    fetcher = DirectoryFetcher(_CACHE_FILE)
    fetcher._read_cache(0)
    fetcher._load_cached_consensus()
    fetcher._load_microdescs()


TARGETS = (
    _http,
    _chunked,
    _consensus,
    _microdescriptors,
    _server_descriptor,
    _certificate,
    _intro,
    _onion_descriptor,
    _resolve,
    _cache,
)


def _run(target, payload: bytes) -> None:
    try:
        target(payload)
    except _EXPECTED:
        pass


def test_one_input(data: bytes) -> None:
    """Atheris entry point: choose a parser, then fuzz its input bytes."""
    if atheris is None:
        raise RuntimeError("atheris is required for test_one_input")
    if not data:
        return
    _run(TARGETS[data[0] % len(TARGETS)], data[1:])


def smoke() -> int:
    seed = b"network-status-version 3 microdesc\n" + b"x" * 256
    cases = [b"", b"\x00", b"HTTP/1.0 200 OK\r\n\r\n", seed, b"r x y"]
    for target in TARGETS:
        for case in cases:
            _run(target, case)
    print("fuzz smoke: ok")
    return 0


if __name__ == "__main__":
    if "--smoke" in sys.argv:
        raise SystemExit(smoke())
    if atheris is None:
        print("atheris is not installed; run with --smoke or install atheris")
        raise SystemExit(2)
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
