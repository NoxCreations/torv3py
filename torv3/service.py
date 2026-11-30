"""Host native Tor v3 onion services.

The client-side half of rend-spec-v3 lives in :mod:`torv3.onion`.  This module
implements the service-side counterpart: persistent identity keys, descriptor
construction and publication, introduction-point management, INTRODUCE2
processing, rendezvous establishment, and forwarding a rendezvous stream to a
local TCP endpoint.

The implementation deliberately reuses the circuits, directory information and
cryptographic primitives from the rest of :mod:`torv3`; it is not a second Tor
implementation.  Publication and introduction circuits still need a real Tor
network.  The descriptor and hs-ntor helpers are pure and can be exercised
offline, as the tests do.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from .cells import Commands
from .certs import build_ed25519_cert
from .circuit import Circuit
from .crypto import (
    AESCTR,
    ed25519_public_key,
    ed25519_sign,
    ed25519_sign_blinded,
    mac_sha3,
    x25519,
    x25519_generate,
    x25519_public_to_ed25519,
)
from .directory import RelayInfo
from .errors import TorError, TorOnionError
from .onion import (
    M_HSEXPAND,
    PERIOD_LENGTH_MINUTES,
    PROTOID,
    T_HSENC,
    T_HSMAC,
    T_HSVERIFY,
    OnionV3,
    encode_address,
    encode_lspecs,
)

MAX_INTRO_POINTS = 8
DEFAULT_INTRO_POINTS = 3

ESTABLISH_INTRO_SIG_PREFIX = b"Tor establish-intro cell v1"
DESCRIPTOR_SIG_PREFIX = b"Tor onion service descriptor sig v3"

MESSAGE_BLOCK = "-----BEGIN MESSAGE-----"


# ---------------------------------------------------------------------------
# Identity and introduction-point state
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ServiceIdentity:
    """Long-lived v3 onion service identity and descriptor signing keys."""

    identity_seed: bytes
    signing_seed: bytes
    identity_public: bytes = field(init=False)
    signing_public: bytes = field(init=False)
    hostname: str = field(init=False)

    def __post_init__(self) -> None:
        if len(self.identity_seed) != 32 or len(self.signing_seed) != 32:
            raise TorOnionError("Onion service seeds must be 32 bytes")
        self.identity_public = ed25519_public_key(self.identity_seed)
        self.signing_public = ed25519_public_key(self.signing_seed)
        self.hostname = encode_address(self.identity_public)

    @classmethod
    def generate(cls) -> "ServiceIdentity":
        return cls(secrets.token_bytes(32), secrets.token_bytes(32))

    @classmethod
    def load_or_create(cls, directory: str) -> "ServiceIdentity":
        """Load a service identity, creating and persisting one if needed."""
        os.makedirs(directory, mode=0o700, exist_ok=True)
        identity_path = os.path.join(directory, "identity.key")
        signing_path = os.path.join(directory, "signing.key")
        hostname_path = os.path.join(directory, "hostname")

        if os.path.exists(identity_path) and os.path.exists(signing_path):
            identity_seed = _read_key(identity_path)
            signing_seed = _read_key(signing_path)
            identity = cls(identity_seed, signing_seed)
        else:
            identity = cls.generate()
            _write_key(identity_path, identity.identity_seed)
            _write_key(signing_path, identity.signing_seed)

        expected = identity.hostname + "\n"
        try:
            with open(hostname_path, encoding="ascii") as handle:
                recorded = handle.read()
        except FileNotFoundError:
            recorded = ""
        if recorded != expected:
            with open(hostname_path, "w", encoding="ascii") as handle:
                handle.write(expected)
        return identity

    def save(self, directory: str) -> None:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        _write_key(os.path.join(directory, "identity.key"), self.identity_seed)
        _write_key(os.path.join(directory, "signing.key"), self.signing_seed)
        with open(os.path.join(directory, "hostname"), "w", encoding="ascii") as handle:
            handle.write(self.hostname + "\n")


def _read_key(path: str) -> bytes:
    with open(path, "rb") as handle:
        value = handle.read()
    if len(value) != 32:
        raise TorOnionError(f"Key file {path} must contain exactly 32 bytes")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value


def _write_key(path: str, value: bytes) -> None:
    temporary = path + ".tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(value)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


@dataclass(slots=True)
class IntroductionPoint:
    """Keys and circuit for one introduction point."""

    relay: RelayInfo
    link_specifiers: list[dict]
    auth_seed: bytes
    enc_private: bytes
    auth_public: bytes = field(init=False)
    enc_public: bytes = field(init=False)
    circuit: Circuit | None = None
    established: bool = False

    def __post_init__(self) -> None:
        if len(self.auth_seed) != 32 or len(self.enc_private) != 32:
            raise TorOnionError("Introduction-point seeds must be 32 bytes")
        self.auth_public = ed25519_public_key(self.auth_seed)
        self.enc_public = x25519_generate_from_private(self.enc_private)

    @classmethod
    def generate(cls, relay: RelayInfo) -> "IntroductionPoint":
        from .client import link_specifiers_for

        if relay.ntor_onion_key is None:
            raise TorOnionError("Introduction point has no ntor onion key")
        return cls(
            relay=relay,
            link_specifiers=link_specifiers_for(relay),
            auth_seed=secrets.token_bytes(32),
            enc_private=secrets.token_bytes(32),
        )


def x25519_generate_from_private(private: bytes) -> bytes:
    """Derive an X25519 public key from a raw private key."""
    if len(private) != 32:
        raise TorOnionError("X25519 private key must be 32 bytes")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    return (
        X25519PrivateKey.from_private_bytes(private)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


# ---------------------------------------------------------------------------
# Descriptor construction
# ---------------------------------------------------------------------------


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _encrypt_layer(
    plaintext: bytes,
    secret_data: bytes,
    subcredential: bytes,
    revision: int,
    string_constant: bytes,
) -> bytes:
    if len(plaintext) % 16:
        raise TorOnionError("Descriptor plaintext must be a multiple of 16 bytes")
    salt = secrets.token_bytes(16)
    secret_input = secret_data + subcredential + struct.pack(">Q", revision)
    keys = hashlib.shake_256(secret_input + salt + string_constant).digest(80)
    key, iv, mac_key = keys[:32], keys[32:48], keys[48:80]
    ciphertext = AESCTR(key, iv).encrypt(plaintext)
    mac = hashlib.sha3_256(
        struct.pack(">Q", 32) + mac_key + struct.pack(">Q", 16) + salt + ciphertext
    ).digest()
    return salt + ciphertext + mac


def _pad16(data: bytes) -> bytes:
    return data + b"\x00" * ((16 - len(data) % 16) % 16)


def _intro_point_lines(point: IntroductionPoint, signing_seed: bytes) -> list[str]:
    relay_key = point.relay.ntor_onion_key
    if relay_key is None:
        raise TorOnionError("Introduction point has no onion key")
    auth_cert = build_ed25519_cert(
        0x09,
        point.auth_public,
        lambda body: ed25519_sign(signing_seed, body),
        extensions={4: ed25519_public_key(signing_seed)},
        expires=int(time.time()) + 3 * 3600,
    )
    enc_cert = build_ed25519_cert(
        0x0B,
        x25519_public_to_ed25519(point.enc_public),
        lambda body: ed25519_sign(signing_seed, body),
        extensions={4: ed25519_public_key(signing_seed)},
        expires=int(time.time()) + 3 * 3600,
    )
    lines = [
        "introduction-point "
        + _b64(bytes([len(point.link_specifiers)]) + encode_lspecs(point.link_specifiers)),
        "onion-key ntor " + _b64(relay_key),
        "auth-key",
        auth_cert.rstrip("\n"),
        "enc-key ntor " + _b64(point.enc_public),
        "enc-key-cert",
        enc_cert.rstrip("\n"),
    ]
    return lines


def build_descriptor(
    identity: ServiceIdentity,
    intro_points: list[IntroductionPoint],
    *,
    revision: int = 1,
    lifetime: int = 180,
    timestamp: int | None = None,
    period_length: int = PERIOD_LENGTH_MINUTES,
) -> bytes:
    """Build and sign a complete v3 hidden-service descriptor.

    The descriptor contains every supplied introduction point.  It is padded in
    10 KiB increments as required by rend-spec-v3, then encrypted in the two
    standard layers and signed by the descriptor signing key.  No network access
    is performed.
    """
    if not intro_points:
        raise TorOnionError("A descriptor needs at least one introduction point")
    if not 30 <= lifetime <= 720:
        raise TorOnionError("Descriptor lifetime must be between 30 and 720 minutes")
    if len(intro_points) > MAX_INTRO_POINTS:
        raise TorOnionError("Too many introduction points")

    now = int(time.time()) if timestamp is None else int(timestamp)
    onion = OnionV3(identity.hostname, timestamp=now, period_length=period_length)
    period_num = onion.period_num

    inner_lines = ["create2-formats 2"]
    for point in intro_points:
        inner_lines.extend(_intro_point_lines(point, identity.signing_seed))
    inner = _pad16(("\n".join(inner_lines) + "\n").encode("latin-1"))
    inner = inner + b"\x00" * ((10_240 - len(inner) % 10_240) % 10_240)
    inner_blob = _encrypt_layer(
        inner,
        onion.blinded,
        onion.subcred,
        revision,
        b"hsdir-encrypted-data",
    )

    ephemeral_private, ephemeral_public = x25519_generate()
    del ephemeral_private
    first_lines = [
        f"descriptor-lifetime {lifetime}",
        "desc-auth-type x25519",
        "desc-auth-ephemeral-key " + _b64(ephemeral_public),
        "encrypted",
        MESSAGE_BLOCK,
        base64.encodebytes(inner_blob).decode("ascii").rstrip("\n"),
        "-----END MESSAGE-----",
    ]
    first = _pad16(("\n".join(first_lines) + "\n").encode("latin-1"))
    first = first + b"\x00" * ((10_240 - len(first) % 10_240) % 10_240)
    outer_blob = _encrypt_layer(
        first,
        onion.blinded,
        onion.subcred,
        revision,
        b"hsdir-superencrypted-data",
    )

    descriptor_cert = build_ed25519_cert(
        0x08,
        identity.signing_public,
        lambda body: ed25519_sign_blinded(
            identity.identity_seed, body, period_num, period_length
        ),
        extensions={4: onion.blinded},
        expires=now + max(3 * 3600, lifetime * 60 + 3600),
    )

    body = (
        "hs-descriptor 3\n"
        f"descriptor-lifetime {lifetime}\n"
        "descriptor-signing-key-cert\n"
        f"{descriptor_cert}"
        f"revision-counter {revision}\n"
        "superencrypted\n"
        f"{MESSAGE_BLOCK}\n"
        f"{base64.encodebytes(outer_blob).decode('ascii')}"
        "-----END MESSAGE-----\n"
    )
    signature = ed25519_sign(identity.signing_seed, DESCRIPTOR_SIG_PREFIX + body.encode("latin-1"))
    # Tor's ed25519_signature_to_base64() omits the trailing padding; the
    # HSDir parser requires the canonical 86-character form.
    descriptor = body + "signature " + _b64(signature).rstrip("=") + "\n"
    if len(descriptor) > 65_536:
        raise TorOnionError("Descriptor exceeds the 64 KiB limit")
    return descriptor.encode("latin-1")


# ---------------------------------------------------------------------------
# INTRODUCE2 and RENDEZVOUS1
# ---------------------------------------------------------------------------


def _parse_lspecs_bytes(raw: bytes) -> list[dict]:
    if not raw:
        raise TorOnionError("Empty link-specifier list")
    count = raw[0]
    if count > 16:
        raise TorOnionError("Too many link specifiers")
    offset = 1
    specs: list[dict] = []
    for _ in range(count):
        if offset + 2 > len(raw):
            raise TorOnionError("Truncated link specifier")
        spec_type = raw[offset]
        length = raw[offset + 1]
        offset += 2
        if offset + length > len(raw):
            raise TorOnionError("Truncated link specifier")
        specs.append({"type": spec_type, "data": raw[offset : offset + length]})
        offset += length
    return specs


def _skip_introduce_extensions(payload: bytes, offset: int) -> int:
    if offset >= len(payload):
        raise TorOnionError("Truncated INTRODUCE2 extension count")
    count = payload[offset]
    offset += 1
    for _ in range(count):
        if offset + 2 > len(payload):
            raise TorOnionError("Truncated INTRODUCE2 extension")
        length = payload[offset + 1]
        offset += 2
        if offset + length > len(payload):
            raise TorOnionError("Truncated INTRODUCE2 extension")
        # Unknown extensions are ignored, as required by the extensible
        # INTRODUCE format.  Their bytes remain part of the MAC input.
        offset += length
    return offset


def process_introduce2(
    point: IntroductionPoint,
    onion: OnionV3,
    payload: bytes,
) -> dict:
    """Validate and decrypt an INTRODUCE2 cell for *point*.

    Returns a context dictionary suitable for :func:`build_rendezvous1`.  This
    is the service-side inverse of :meth:`OnionV3.build_introduce1`.
    """
    if len(payload) < 20 + 1 + 2 + 32 + 1 + 32 + 32:
        raise TorOnionError("INTRODUCE2 cell is too short")

    offset = 20  # legacy key ID
    auth_type = payload[offset]
    offset += 1
    if auth_type != 2:
        raise TorOnionError(f"Unsupported INTRODUCE2 auth type {auth_type}")
    auth_length = struct.unpack(">H", payload[offset : offset + 2])[0]
    offset += 2
    if auth_length != 32:
        raise TorOnionError("INTRODUCE2 auth key must be 32 bytes")
    auth_key = payload[offset : offset + 32]
    offset += 32
    if not hmac.compare_digest(auth_key, point.auth_public):
        raise TorOnionError("INTRODUCE2 auth key does not match this introduction point")

    header_end = _skip_introduce_extensions(payload, offset)
    header = payload[:header_end]
    offset = header_end
    if offset + 32 + 32 > len(payload):
        raise TorOnionError("Truncated INTRODUCE2 body")
    client_public = payload[offset : offset + 32]
    offset += 32
    ciphertext = payload[offset:-32]
    received_mac = payload[-32:]

    exp = x25519(point.enc_private, client_public)
    secret = exp + auth_key + client_public + point.enc_public + PROTOID
    keys = hashlib.shake_256(
        secret + T_HSENC + M_HSEXPAND + onion.subcred
    ).digest(64)
    enc_key, mac_key = keys[:32], keys[32:]
    expected_mac = hashlib.sha3_256(
        struct.pack(">Q", 32) + mac_key + header + client_public + ciphertext
    ).digest()
    if not hmac.compare_digest(expected_mac, received_mac):
        raise TorOnionError("INTRODUCE2 MAC verification failed")

    plaintext = AESCTR(enc_key, b"\x00" * 16).decrypt(ciphertext)
    if len(plaintext) < 20 + 1 + 1 + 2 + 32 + 1:
        raise TorOnionError("INTRODUCE2 plaintext is too short")
    cookie = plaintext[:20]
    offset = 20
    offset = _skip_introduce_extensions(plaintext, offset)
    if offset >= len(plaintext):
        raise TorOnionError("INTRODUCE2 has no rendezvous key")
    key_type = plaintext[offset]
    offset += 1
    if key_type != 1:
        raise TorOnionError(f"Unsupported rendezvous key type {key_type}")
    if offset + 2 > len(plaintext):
        raise TorOnionError("Truncated rendezvous key length")
    key_length = struct.unpack(">H", plaintext[offset : offset + 2])[0]
    offset += 2
    if key_length != 32 or offset + 32 > len(plaintext):
        raise TorOnionError("Invalid rendezvous onion key")
    rendezvous_key = plaintext[offset : offset + 32]
    offset += 32
    if offset >= len(plaintext):
        raise TorOnionError("INTRODUCE2 has no link-specifier count")
    spec_count = plaintext[offset]
    if spec_count == 0 or spec_count > 16:
        raise TorOnionError("Invalid rendezvous link-specifier count")
    specs = _parse_lspecs_bytes(plaintext[offset:])

    return {
        "cookie": cookie,
        "client_public": client_public,
        "rendezvous_key": rendezvous_key,
        "rendezvous_specs": specs,
        "auth_key": auth_key,
        "enc_key": point.enc_public,
        "intro_private": point.enc_private,
        "point": point,
        "onion": onion,
    }


def build_rendezvous1(context: dict) -> dict:
    """Build the service's RENDEZVOUS1 payload and circuit keys."""
    if len(context["cookie"]) != 20:
        raise TorOnionError("Rendezvous cookie must be 20 bytes")
    ephemeral_private, ephemeral_public = x25519_generate()
    exp_service = x25519(ephemeral_private, context["client_public"])
    exp_intro = x25519(context["intro_private"], context["client_public"])
    secret = (
        exp_service
        + exp_intro
        + context["auth_key"]
        + context["enc_key"]
        + context["client_public"]
        + ephemeral_public
        + PROTOID
    )
    seed = mac_sha3(secret, T_HSENC)
    verify = mac_sha3(secret, T_HSVERIFY)
    auth_input = (
        verify
        + context["auth_key"]
        + context["enc_key"]
        + ephemeral_public
        + context["client_public"]
        + PROTOID
        + b"Server"
    )
    auth = mac_sha3(auth_input, T_HSMAC)
    keys = hashlib.shake_256(seed + M_HSEXPAND).digest(128)
    handshake_info = ephemeral_public + auth
    return {
        # RENDEZVOUS1 is COOKIE | HANDSHAKE_INFO; the rendezvous relay forwards
        # only HANDSHAKE_INFO to the client in RENDEZVOUS2.
        "payload": context["cookie"] + handshake_info,
        "handshake_info": handshake_info,
        "server_public": ephemeral_public,
        "keys": {
            "df": keys[:32],
            "db": keys[32:64],
            "kf": keys[64:96],
            "kb": keys[96:128],
        },
    }


# ---------------------------------------------------------------------------
# Service lifecycle
# ---------------------------------------------------------------------------


class TorOnionService:
    """A native v3 onion service forwarding connections to a local TCP port.

    ``start`` is non-blocking: it establishes introduction points, publishes a
    descriptor, and starts background loops that keep the service alive.  Call
    :meth:`stop` to close all circuits and the local forwarding state.
    """

    def __init__(
        self,
        client,
        target_host: str,
        target_port: int,
        *,
        service_dir: str | None = None,
        identity: ServiceIdentity | None = None,
        intro_points: int = DEFAULT_INTRO_POINTS,
        lifetime: int = 180,
        period_length: int = PERIOD_LENGTH_MINUTES,
        descriptor_revision: int = 1,
    ) -> None:
        if not 0 < target_port < 65_536:
            raise TorOnionError("Target port must be between 1 and 65535")
        if not 0 < intro_points <= MAX_INTRO_POINTS:
            raise TorOnionError("Invalid number of introduction points")
        if not 30 <= lifetime <= 720:
            raise TorOnionError("Descriptor lifetime must be between 30 and 720 minutes")
        if identity is None:
            identity = (
                ServiceIdentity.load_or_create(service_dir)
                if service_dir is not None
                else ServiceIdentity.generate()
            )
        elif service_dir is not None:
            identity.save(service_dir)

        self.client = client
        self.target_host = target_host
        self.target_port = target_port
        self.service_dir = service_dir
        self.identity = identity
        self.intro_point_count = intro_points
        self.lifetime = lifetime
        self.period_length = period_length
        self.revision = descriptor_revision
        self.intro_points: list[IntroductionPoint] = []
        self.descriptor: bytes | None = None
        self._running = False
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._threads: list[threading.Thread] = []
        self._connection_threads: list[threading.Thread] = []
        self._seen_introductions: set[bytes] = set()
        self._seen_lock = threading.Lock()
        self.last_error: str | None = None

    @property
    def hostname(self) -> str:
        return self.identity.hostname

    def start(self) -> "TorOnionService":
        """Establish introduction points, publish, and start maintenance."""
        with self._lock:
            if self._running:
                return self
            self._stop.clear()
            self._running = True

        try:
            if not self.client.relays:
                self.client.bootstrap()
            self._refresh_introduction_points()
            self._publish()
        except BaseException:
            self.stop()
            raise

        thread = threading.Thread(
            target=self._maintenance_loop,
            name=f"torv3-hs-{self.hostname[:12]}",
            daemon=True,
        )
        thread.start()
        self._threads.append(thread)
        return self

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._stop.set()
            points = list(self.intro_points)
            self.intro_points.clear()
            threads = list(self._threads)
            self._threads.clear()
            connections = list(self._connection_threads)
            self._connection_threads.clear()

        for point in points:
            if point.circuit is not None:
                try:
                    point.circuit.close()
                except TorError:
                    pass
                point.circuit = None
        for thread in threads + connections:
            if thread is not threading.current_thread():
                thread.join(timeout=2.0)

    def _maintenance_loop(self) -> None:
        while not self._stop.wait(max(30.0, self.lifetime * 30.0)):
            try:
                if len([p for p in self.intro_points if p.established]) < self.intro_point_count:
                    self._refresh_introduction_points()
                self.revision += 1
                self._publish()
            except Exception as exc:  # pragma: no cover - depends on the network
                self.last_error = str(exc)

    def _refresh_introduction_points(self) -> None:
        with self._lock:
            active = [point for point in self.intro_points if point.established]
            self.intro_points = active
            need = self.intro_point_count - len(active)

        used = {point.relay.fingerprint for point in active}
        failed: set[str] = set()
        attempts = 0
        while need > 0 and attempts < self.intro_point_count * 4 and not self._stop.is_set():
            attempts += 1
            try:
                candidate = self.client.pick_path(
                    1, ("Fast", "Running"), tuple(failed)
                )[0]
            except TorError as exc:
                self.last_error = str(exc)
                continue
            if candidate.fingerprint in used:
                continue
            if candidate.ntor_onion_key is None:
                try:
                    self.client.directory.fetch_microdescriptors([candidate])
                except TorError as exc:
                    self.last_error = str(exc)
                    continue
            try:
                point = IntroductionPoint.generate(candidate)
            except Exception as exc:
                self.last_error = str(exc)
                continue
            try:
                self._establish_intro(point)
            except Exception as exc:
                self.last_error = str(exc)
                # A relay whose ORPort refused the link cannot host this
                # introduction point on any path, so never pick it again.
                failed.add(candidate.fingerprint)
                if point.circuit is not None:
                    try:
                        point.circuit.close()
                    except TorError:
                        pass
                continue
            with self._lock:
                self.intro_points.append(point)
            used.add(candidate.fingerprint)
            need -= 1

        if need > 0:
            raise TorOnionError(
                f"Could not establish {self.intro_point_count} introduction points"
            )

    def _establish_intro(self, point: IntroductionPoint) -> None:
        circuit = self.client._build_circuit_to(point.relay)
        try:
            kh = circuit.handshake_digest()
            prefix = (
                b"\x02"
                + struct.pack(">H", 32)
                + point.auth_public
                + b"\x00"
            )
            handshake_auth = mac_sha3(kh, prefix)
            signed = prefix + handshake_auth
            signature = ed25519_sign(
                point.auth_seed, ESTABLISH_INTRO_SIG_PREFIX + signed
            )
            payload = signed + struct.pack(">H", 64) + signature
            circuit.send_relay(
                Commands.RELAY_ESTABLISH_INTRO,
                0,
                payload,
                circuit.hop_count() - 1,
            )
            reply = circuit.wait_for_relay(Commands.RELAY_INTRO_ESTABLISHED, 30.0)
            # Modern relays send STATUS(1) | N_EXTENSIONS(1); success is 0x00.
            # Older relays sent an empty body, which is also success.
            if reply[2][:1] not in (b"", b"\x00"):
                raise TorOnionError("Introduction point rejected ESTABLISH_INTRO")
        except BaseException:
            circuit.close()
            raise

        point.circuit = circuit
        point.established = True
        thread = threading.Thread(
            target=self._intro_loop,
            args=(point,),
            name=f"torv3-hs-intro-{point.relay.nickname}",
            daemon=True,
        )
        thread.start()
        self._threads.append(thread)

    def _intro_loop(self, point: IntroductionPoint) -> None:
        circuit = point.circuit
        if circuit is None:
            return
        try:
            while not self._stop.is_set() and not circuit.closed:
                try:
                    event = circuit.next_relay_event(1.0)
                except TorError as exc:
                    self.last_error = str(exc)
                    break
                if event is None:
                    continue
                command, stream_id, data, _ = event
                if stream_id != 0 or command != Commands.RELAY_INTRODUCE2:
                    continue
                try:
                    self._handle_introduce2(point, data)
                except Exception as exc:  # pragma: no cover - malformed network input
                    self.last_error = str(exc)
        finally:
            point.established = False
            point.circuit = None

    def _handle_introduce2(self, point: IntroductionPoint, payload: bytes) -> None:
        replay_key = hashlib.sha3_256(payload).digest()
        with self._seen_lock:
            if replay_key in self._seen_introductions:
                return
            if len(self._seen_introductions) >= 4096:
                self._seen_introductions.clear()
            self._seen_introductions.add(replay_key)
        onion = OnionV3(
            self.identity.hostname,
            timestamp=int(time.time()),
            period_length=self.period_length,
        )
        context = process_introduce2(point, onion, payload)
        relay = self.client.relay_from_link_specifiers(context["rendezvous_specs"])
        if relay is None:
            raise TorOnionError("Rendezvous point is not in the current consensus")
        # The client has already sent ESTABLISH_RENDEZVOUS and owns the
        # cookie.  Sending ESTABLISH_RENDEZVOUS again would be a duplicate
        # cookie and the rendezvous point would destroy this circuit.  The
        # service only builds its half and sends RENDEZVOUS1, which the
        # rendezvous point forwards to the waiting client as RENDEZVOUS2.
        rendezvous = self.client._build_circuit_to(relay)
        try:
            handshake = build_rendezvous1(context)
            rendezvous.send_relay(
                Commands.RELAY_RENDEZVOUS1,
                0,
                handshake["payload"],
                rendezvous.hop_count() - 1,
            )
            keys = handshake["keys"]
            # The hidden service's forward direction is the client's backward
            # direction; see rend-spec-v3 "Key expansion".
            rendezvous.add_rendezvous_layer(
                keys["db"], keys["df"], keys["kb"], keys["kf"]
            )
        except BaseException:
            rendezvous.close()
            raise

        thread = threading.Thread(
            target=self._serve_rendezvous,
            args=(rendezvous,),
            name=f"torv3-hs-rv-{relay.nickname}",
            daemon=True,
        )
        thread.start()
        self._connection_threads.append(thread)

    def _serve_rendezvous(self, circuit: Circuit) -> None:
        try:
            event = circuit.next_relay_event(30.0)
            if event is None:
                return
            command, stream_id, _, _ = event
            if command != Commands.RELAY_BEGIN:
                return
            local = socket.create_connection(
                (self.target_host, self.target_port), timeout=15.0
            )
            local.settimeout(0.2)
            circuit.send_relay(
                Commands.RELAY_CONNECTED,
                stream_id,
                b"",
                circuit.hop_count() - 1,
            )
        except (OSError, TorError):
            try:
                circuit.send_relay(
                    Commands.RELAY_END,
                    locals().get("stream_id", 0),
                    b"\x04",
                    circuit.hop_count() - 1,
                )
            except TorError:
                pass
            circuit.close()
            return

        done = threading.Event()

        def local_to_tor() -> None:
            try:
                while not done.is_set():
                    try:
                        data = local.recv(16_384)
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    circuit.send_data(stream_id, data)
            except (OSError, TorError):
                pass
            finally:
                done.set()
                try:
                    circuit.close_stream(stream_id)
                except TorError:
                    pass

        def tor_to_local() -> None:
            try:
                while not done.is_set():
                    event = circuit.next_stream_event(stream_id, 0.5)
                    if event is None:
                        continue
                    command, data = event
                    if command == Commands.RELAY_DATA:
                        local.sendall(data)
                    elif command == Commands.RELAY_END:
                        break
            except (OSError, TorError):
                pass
            finally:
                done.set()
                try:
                    circuit.close_stream(stream_id)
                except TorError:
                    pass

        sender = threading.Thread(target=local_to_tor, daemon=True)
        receiver = threading.Thread(target=tor_to_local, daemon=True)
        sender.start()
        receiver.start()
        done.wait()
        try:
            local.close()
        except OSError:
            pass
        try:
            circuit.close()
        except TorError:
            pass

    def _publish(self) -> None:
        if not self.intro_points:
            raise TorOnionError("No introduction points are available")
        descriptor = build_descriptor(
            self.identity,
            self.intro_points,
            revision=self.revision,
            lifetime=self.lifetime,
            period_length=self.period_length,
        )
        onion = OnionV3(
            self.identity.hostname,
            timestamp=int(time.time()),
            period_length=self.period_length,
        )
        published = 0
        errors: list[str] = []
        for replica in (1, 2):
            for hsdir in self.client.responsible_hsdirs(onion, replica):
                circuit = None
                try:
                    circuit = self.client._build_circuit_to(hsdir)
                    onion.publish_descriptor(circuit, descriptor)
                    published += 1
                except Exception as exc:
                    errors.append(str(exc))
                finally:
                    if circuit is not None:
                        try:
                            circuit.close()
                        except TorError:
                            pass
        if published == 0:
            self.last_error = errors[-1] if errors else "no responsible HSDir"
            raise TorOnionError(f"Descriptor was not published: {self.last_error}")
        self.descriptor = descriptor


# A short, conventional alias for callers that do not need the Tor prefix.
OnionService = TorOnionService


# ---------------------------------------------------------------------------
# Self-check used by the offline tests
# ---------------------------------------------------------------------------


def verify_descriptor(identity: ServiceIdentity, descriptor: bytes) -> dict:
    """Decrypt a descriptor with the service's public identity (test helper)."""
    onion = OnionV3(identity.hostname)
    return onion.decrypt_descriptor(descriptor)
