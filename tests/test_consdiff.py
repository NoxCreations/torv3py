import hashlib
import unittest

from torv3.consdiff import (
    apply_consensus_diff,
    document_digest,
    looks_like_diff,
    parse_diff_header,
    signed_digest,
    signed_part,
)
from torv3.errors import TorDirectoryError

SIGNATURES = (
    b"directory-signature ABCD EF01\n"
    b"-----BEGIN SIGNATURE-----\n"
    b"AAAA\n"
    b"-----END SIGNATURE-----\n"
)

CONSENSUS = (
    b"network-status-version 3 microdesc\n"
    b"valid-after 2026-11-29 20:00:00\n"
    b"fresh-until 2026-11-29 21:00:00\n"
    b"foo bar\n" + SIGNATURES
)

TARGET = (
    b"network-status-version 3 microdesc\n"
    b"valid-after 2026-11-29 20:00:00\n"
    b"fresh-until 2026-11-29 21:00:00\n"
    b"foo baz\n"
    b"directory-signature ABCD EF01\n"
    b"-----BEGIN SIGNATURE-----\n"
    b"BBBB\n"
    b"-----END SIGNATURE-----\n"
)


def make_diff(base: bytes, target: bytes, commands: bytes | None = None) -> bytes:
    """A diff replacing line 4 onwards, the way tor generates them."""
    if commands is None:
        block = b"\n".join(target.split(b"\n")[3:-1])
        commands = b"4,$d\n3a\n" + block + b"\n.\n"
    return (
        b"network-status-diff-version 1\n"
        b"hash "
        + signed_digest(base).hex().upper().encode()
        + b" "
        + document_digest(target).hex().upper().encode()
        + b"\n"
        + commands
    )


class ConsensusDiffTests(unittest.TestCase):
    def test_looks_like_diff(self) -> None:
        self.assertTrue(looks_like_diff(make_diff(CONSENSUS, TARGET)))
        self.assertFalse(looks_like_diff(CONSENSUS))

    def test_signed_part_stops_at_first_signature_space(self) -> None:
        self.assertEqual(
            signed_part(CONSENSUS),
            CONSENSUS[: CONSENSUS.find(b"directory-signature ") + len(b"directory-signature ")],
        )
        self.assertTrue(signed_part(CONSENSUS).endswith(b"directory-signature "))
        self.assertEqual(
            signed_digest(CONSENSUS),
            hashlib.sha3_256(signed_part(CONSENSUS)).digest(),
        )

    def test_header_digests(self) -> None:
        from_digest, to_digest = parse_diff_header(make_diff(CONSENSUS, TARGET))
        self.assertEqual(from_digest, signed_digest(CONSENSUS))
        self.assertEqual(to_digest, document_digest(TARGET))

    def test_apply_round_trip(self) -> None:
        self.assertEqual(apply_consensus_diff(CONSENSUS, make_diff(CONSENSUS, TARGET)), TARGET)

    def test_append_and_change_commands(self) -> None:
        # Replace line 2, then append after line 1 (commands in reverse order).
        target = (
            b"network-status-version 3 microdesc\n"
            b"valid-after 2026-11-29 20:30:00\n"
            b"fresh-until 2026-11-29 21:00:00\n"
            b"extra line\n" + SIGNATURES
        )
        appended = b"\n".join(target.split(b"\n")[3:-1])
        diff = make_diff(
            CONSENSUS,
            target,
            commands=(
                b"4,$d\n3a\n"
                + appended
                + b"\n.\n2c\nvalid-after 2026-11-29 20:30:00\n.\n"
            ),
        )
        self.assertEqual(apply_consensus_diff(CONSENSUS, diff), target)

    def test_rejects_wrong_from_digest(self) -> None:
        diff = make_diff(CONSENSUS, TARGET).replace(
            signed_digest(CONSENSUS).hex().upper().encode(),
            b"00" * 32,
        )
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_wrong_to_digest(self) -> None:
        diff = make_diff(CONSENSUS, TARGET)
        header, _, body = diff.partition(b"\n")
        body = body.replace(
            document_digest(TARGET).hex().upper().encode(), b"11" * 32, 1
        )
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, header + b"\n" + body)

    def test_requires_deleting_old_signatures_first(self) -> None:
        diff = make_diff(CONSENSUS, TARGET, commands=b"3a\nfoo baz\n.\n")
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_unknown_commands(self) -> None:
        diff = make_diff(CONSENSUS, TARGET, commands=b"4,$d\n3x\n")
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_out_of_order_commands(self) -> None:
        diff = make_diff(
            CONSENSUS,
            TARGET,
            commands=b"4,$d\n3a\nfoo baz\n.\n4d\n",
        )
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_unterminated_block(self) -> None:
        diff = make_diff(CONSENSUS, TARGET, commands=b"4,$d\n3a\nfoo baz\n")
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_oversized_diff(self) -> None:
        big = b"4,$d\n" + b"".join(
            b"3a\n" + (b"x" * 200) + b"\n.\n" for _ in range(400)
        )
        diff = make_diff(CONSENSUS, TARGET, commands=big)
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, diff)

    def test_rejects_bad_header(self) -> None:
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, b"network-status-diff-version 2\n")
        with self.assertRaises(TorDirectoryError):
            apply_consensus_diff(CONSENSUS, b"network-status-diff-version 1\nhash x y\n")


if __name__ == "__main__":
    unittest.main()
