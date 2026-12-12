"""Tor consensus diffs (dir-spec §4.5, appendix E).

A consensus diff is an ed-style patch from the *signed part* of an older
consensus to a newer one.  Clients ask for it with the
``X-Or-Diff-From-Consensus`` header; the response starts with
``network-status-diff-version 1`` instead of ``network-status-version``.
Applying it saves most of the bandwidth of a full consensus refresh, but the
result is only trusted after its digest, signatures and validity window are
checked by :mod:`torv3.directory` like any other consensus.

The diff format is deliberately small: only ``d``, ``c`` and ``a`` commands,
blocks terminated by a lone ``.`` and line numbers counting from one.  Three
guards keep a malicious diff from being expensive or confusing: the
from-digest must match the document we hold, the to-digest must match the
result, and a diff may not be wildly larger than the consensus it patches.
"""

from __future__ import annotations

import hashlib
import re

from .errors import TorDirectoryError

DIFF_PREFIX = b"network-status-diff-version 1\n"
SIGNATURE_MARKER = b"directory-signature "
HASH_LINE = re.compile(rb"hash ([0-9A-Fa-f]{64}) ([0-9A-Fa-f]{64})")
COMMAND = re.compile(r"(\d+)(?:,(\d+|\$))?([dca])")

# dir-spec §4.5.3: reject implausibly large diffs to bound the work an
# authority (or an attacker on that path) can make us do.
DIFF_BYTE_THRESHOLD = 64 * 1024
DIFF_LINE_THRESHOLD = 1024


def looks_like_diff(data: bytes) -> bool:
    """Whether *data* was served as a consensus diff rather than a document."""
    return data.startswith(b"network-status-diff-version")


def signed_part(consensus: bytes) -> bytes:
    """The part covered by the directory signatures.

    Everything up to and including the first ``directory-signature`` and the
    space after it; the signatures themselves are not covered.
    """
    position = consensus.find(SIGNATURE_MARKER)
    if position < 0:
        raise TorDirectoryError("Consensus has no directory-signature line")
    return consensus[: position + len(SIGNATURE_MARKER)]


def signed_digest(consensus: bytes) -> bytes:
    """SHA3-256 of the signed part, the digest diffs are keyed by."""
    return hashlib.sha3_256(signed_part(consensus)).digest()


def document_digest(consensus: bytes) -> bytes:
    """SHA3-256 of the complete consensus, signatures included."""
    return hashlib.sha3_256(consensus).digest()


def parse_diff_header(diff: bytes) -> tuple[bytes, bytes]:
    """Return ``(from_digest, to_digest)`` from a diff's first two lines."""
    first_end = diff.find(b"\n")
    if first_end < 0 or diff[: first_end + 1] != DIFF_PREFIX:
        raise TorDirectoryError("Not a version 1 consensus diff")
    second_end = diff.find(b"\n", first_end + 1)
    if second_end < 0:
        raise TorDirectoryError("Consensus diff has no hash line")
    match = HASH_LINE.fullmatch(diff[first_end + 1 : second_end])
    if not match:
        raise TorDirectoryError("Malformed consensus diff hash line")
    return bytes.fromhex(match.group(1).decode()), bytes.fromhex(match.group(2).decode())


def _check_size(consensus: bytes, diff: bytes) -> None:
    diff_bytes = len(diff)
    diff_lines = diff.count(b"\n")
    if diff_bytes >= DIFF_BYTE_THRESHOLD and diff_bytes >= len(consensus) * 2:
        raise TorDirectoryError("Consensus diff is implausibly large")
    consensus_lines = consensus.count(b"\n")
    if diff_lines >= DIFF_LINE_THRESHOLD and diff_lines >= consensus_lines * 3:
        raise TorDirectoryError("Consensus diff has implausibly many lines")


def _parse_commands(body: bytes) -> list[tuple[int, int | None, str, list[str]]]:
    lines = body.split(b"\n")
    commands: list[tuple[int, int | None, str, list[str]]] = []
    index = 0
    previous_low: int | None = None

    while index < len(lines):
        raw = lines[index].decode("latin-1")
        index += 1
        if not raw:
            continue
        match = COMMAND.fullmatch(raw)
        if not match:
            raise TorDirectoryError(f"Unsupported consensus diff command: {raw[:20]!r}")

        low = int(match.group(1))
        high_text = match.group(2)
        action = match.group(3)
        if low <= 0:
            raise TorDirectoryError("Consensus diff line numbers start at 1")
        high: int | None
        if high_text is None:
            high = low
        elif high_text == "$":
            high = None
        else:
            high = int(high_text)
            if high < low:
                raise TorDirectoryError("Consensus diff range is reversed")

        block: list[str] = []
        if action in ("c", "a"):
            while True:
                if index >= len(lines):
                    raise TorDirectoryError("Consensus diff block is not terminated")
                text = lines[index].decode("latin-1")
                index += 1
                if text == ".":
                    break
                if text.rstrip() == ".":
                    raise TorDirectoryError("Consensus diff block line is a bare dot")
                block.append(text)

        # Commands are generated back to front, so a later command may only
        # refer to an earlier line of the document.
        if previous_low is not None and low >= previous_low:
            raise TorDirectoryError("Consensus diff commands are not in reverse order")
        previous_low = low
        commands.append((low, high, action, block))

    if not commands:
        raise TorDirectoryError("Consensus diff has no commands")
    return commands


def apply_consensus_diff(consensus: bytes, diff: bytes) -> bytes:
    """Apply *diff* to *consensus* and verify the result's digest.

    Returns the new consensus bytes.  Raises :class:`TorDirectoryError` if the
    diff is malformed, does not apply to this document, or produces a document
    whose digest does not match the ``hash`` line.
    """
    from_digest, to_digest = parse_diff_header(diff)
    if signed_digest(consensus) != from_digest:
        raise TorDirectoryError("Consensus diff does not apply to this consensus")
    _check_size(consensus, diff)

    body = diff.split(b"\n", 2)[2]
    commands = _parse_commands(body)

    # The first command must drop the old signatures: the diff was computed
    # from the signed part, which ends mid-line, so it cannot address them.
    if SIGNATURE_MARKER in consensus:
        low, high, action, _ = commands[0]
        if action != "d" or high is not None:
            raise TorDirectoryError(
                "Consensus diff must start by deleting the old directory signatures"
            )

    lines = consensus.decode("latin-1").splitlines()
    for low, high, action, block in commands:
        start = low - 1
        end = len(lines) if high is None else high
        if start >= len(lines) or end > len(lines) or end < start:
            raise TorDirectoryError("Consensus diff refers past the end of the document")
        if action == "d":
            del lines[start:end]
        elif action == "c":
            lines[start:end] = block
        else:  # append after line *low*
            lines[low:low] = block

    result = "\n".join(lines)
    if result and not result.endswith("\n"):
        result += "\n"
    output = result.encode("latin-1")
    if document_digest(output) != to_digest:
        raise TorDirectoryError("Consensus diff result does not match its digest")
    return output
