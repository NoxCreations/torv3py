# Hosting a v3 onion service

`torv3.service` is the server-side counterpart to the existing client. It
generates persistent Ed25519 identity keys, publishes a signed and encrypted
v3 descriptor to the responsible HSDirs, maintains introduction-point circuits,
handles `INTRODUCE2`, completes the hs-ntor rendezvous, and forwards a
rendezvous stream to one local TCP endpoint.

```python
from torv3 import TorClient
from torv3.service import TorOnionService

client = TorClient("/var/lib/torv3/consensus.json").bootstrap()
service = TorOnionService(
    client,
    "127.0.0.1",
    8080,
    service_dir="/var/lib/torv3/my-service",
    intro_points=3,
).start()
print(service.hostname)  # xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion
```

`start()` is non-blocking. It establishes three-hop circuits to introduction
points, publishes the descriptor for both replicas, and starts maintenance
threads. `stop()` closes the introduction circuits and any active rendezvous.

The service directory contains:

- `identity.key` — the 32-byte Ed25519 service identity seed.
- `signing.key` — the 32-byte descriptor-signing seed.
- `hostname` — the derived `.onion` address.

The key files are created with mode `0600`. Back them up together: losing
`identity.key` changes the onion address permanently. Anyone who reads the
identity seed can impersonate the service; anyone who reads the signing seed
can publish descriptors for the current identity.

## Protocol coverage

The implementation follows rend-spec-v3:

- Ed25519 key blinding, including service-side blinded signing.
- Descriptor signing certificate (type `08`), introduction authentication
  certificate (type `09`) and the Ed25519 equivalent of the introduction
  encryption key (type `0B`).
- Two encrypted descriptor layers (`hsdir-superencrypted-data` and
  `hsdir-encrypted-data`) with the specified 10 KiB padding.
- `POST /tor/hs/3/publish` to every responsible HSDir for replicas 1 and 2.
- `ESTABLISH_INTRO` with the circuit KH handshake MAC and authentication-key
  signature, plus `INTRO_ESTABLISHED` validation.
- Service-side hs-ntor (`INTRODUCE2` → `RENDEZVOUS1`), with the client's
  directional keys reversed for the service.
- `RELAY_BEGIN`/`RELAY_CONNECTED`/`RELAY_DATA`/`RELAY_END` forwarding to the
  configured local TCP target.
- Introduction circuits use the client's ORPort-refusal failover. A candidate
  introduction relay that refuses the TCP link is dropped, replaced with
  another relay, and not picked again while the service refreshes its
  introduction points.

The rendezvous point is chosen by the client and named in its link
specifiers, so the service cannot replace it. If the service cannot reach that
relay, the request fails and the client has to retry with a new rendezvous
point; the service has no alternative path to offer.

The offline tests cover descriptor construction and parsing, identity
persistence, hs-ntor key agreement, MAC rejection and forwarding to a real
loopback echo socket. `tests/live_onion_service.py` performs the full public
path: it bootstraps a real consensus, publishes to the responsible HSDirs,
builds introduction and rendezvous circuits, and verifies bytes through a
loopback echo target. It was run successfully against the public Tor network,
including client descriptor retrieval from an HSDir and an end-to-end echo.

## Threat model

This is a protocol implementation, not an operational security guarantee.

### What the protocol protects

- Descriptor contents, including introduction-point link specifiers, are
  encrypted to the service's blinded identity. Relays that merely store or
  serve the descriptor cannot read the introduction-point list.
- Introduction requests are encrypted with hs-ntor and authenticated to the
  introduction point's advertised key. A relay cannot silently alter the
  rendezvous cookie, onion key or link specifiers without breaking the MAC.
- The descriptor signature and the type-`08` certificate bind the published
  descriptor to the blinded identity, so an HSDir cannot substitute a
  descriptor for a different service.
- `ESTABLISH_INTRO` binds the authentication key to the introduction circuit
  with the circuit handshake digest and an Ed25519 signature.
- Rendezvous key derivation is authenticated in both directions, and the
  rendezvous point only forwards cells after the cookie matches.

### What it does not protect

- **Client authorization is not implemented.** Every descriptor is a public
  service descriptor. Do not put a sensitive service behind this code expecting
  the onion address alone to be an access-control mechanism. The address is
  public and can be discovered or brute-forced if it leaks.
- **No proof of work or introduction DoS defence.** A client can spend
  introduction-point capacity, and the service will attempt a rendezvous for
  each valid `INTRODUCE2` it accepts. Rate limiting must be added in front of
  the target or in a future service implementation.
- **No vanguards, single-onion mode or OnionBalance.** Introduction and
  rendezvous circuits use the client's ordinary three-hop path selection.
  A global adversary can still attempt traffic correlation; the service does
  not claim the anonymity properties of a hardened Tor deployment.
- **The local target is trusted.** The service connects to
  `target_host:target_port` for every accepted rendezvous. Bind the target to
  loopback and authenticate users inside the application. The forwarding layer
  does not inspect HTTP, enforce request limits, or sanitise application data.
- **No persistent connection or replay database.** Descriptors are republished
  periodically with an incrementing revision counter, but the service does not
  persist accepted rendezvous cookies or introduction state across restarts.
- **Key custody is the operator's responsibility.** Seeds are plain files, not
  encrypted at rest. Use full-disk encryption, restrictive ownership and an
  offline backup. A compromised host compromises the onion identity.
- **Clock and consensus assumptions.** Descriptor validity, key blinding,
  HSDir selection, and certificate expiry depend on a roughly correct clock and
  a current, verified consensus. A stale or manipulated consensus degrades
  availability and can expose the service to the wrong HSDirs.
- **No traffic-analysis resistance at the endpoint.** Application metadata,
  response sizes and timing remain observable to the rendezvous point, the
  target and the client.
- **Not independently audited.** The service-side cryptographic construction is
  tested against the existing client and published test vectors, but it has not
  received a third-party security review.

Operators should run the service in a dedicated account or container, expose
only the intended local target, keep the host patched, monitor introduction
failures and descriptor publications, and back up the identity keys offline.
