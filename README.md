# torv3 (Python 3.12+)

A native Tor v3 client: it speaks the Tor link, circuit, and hidden-service
protocols directly. There is **no `tor` process, no SOCKS proxy, and no HTTP
proxy** involved.

It fetches normal HTTP/HTTPS URLs through a three-hop exit circuit and v3
`.onion` URLs through the full descriptor → introduction → rendezvous flow.

## Requirements

- Python 3.12+ (tested on 3.12.8)
- [`cryptography`](https://pypi.org/project/cryptography/) (X25519, Ed25519
  verification, AES-CTR, RSA verification)

Install with [uv](https://docs.astral.sh/uv/) (the interpreter is pinned to
3.12.8 in `.python-version`, so `uv` picks it up automatically):

```bash
cd torv3py
uv venv                  # CPython 3.12.8
uv pip install -e .
```

Or with a plain venv and pip:

```bash
cd torv3py
python3.12 -m venv .venv
. .venv/bin/activate
pip install -e .
```

Or without installing, run from this directory:

```bash
python -m torv3 --help
```

## Quick start

```python
from torv3 import fetch

response = fetch(
    "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
    follow_redirects=True,
)
print(response["status"])
print(response["body"][:200])
```

Clearnet is blocked by default. A normal web URL needs an explicit opt-in:

```python
response = fetch("https://example.com/", follow_redirects=True, allow_clearnet=True)
```

A client can be reused, which keeps the consensus cache and entry guard warm:

```python
from torv3 import TorClient

client = TorClient.create()          # ~/.cache/torv3/consensus.json
client.request("http://example.com/", allow_clearnet=True)
client.request("http://example.com/about", allow_clearnet=True)
```

## CLI

```bash
python -m torv3 http://example.com/ --allow-clearnet -L
python -m torv3 http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/ -L -o page.html
```

`-L` follows up to five redirects. `-i` prints response headers to stderr.
`--cache PATH` overrides the consensus cache. `--client-auth-key` accepts a
32-byte base64 x25519 key for services that require client authorization.

Any method or body works from the shell too, so a POST to an onion service
needs no Python:

```bash
python -m torv3 -X POST --json '{"node":"n1"}' http://svc.onion/register
python -m torv3 -X PUT -F job=7 -F note=done http://svc.onion/state
python -m torv3 -X POST --file dump=results.bin http://svc.onion/upload
python -m torv3 -X POST -d @payload.bin -H 'Content-Type: application/octet-stream' \
    http://svc.onion/blob -o reply.bin -i
```

`-X/--method` defaults to `GET`. The body flags are `--json` (sent as
`application/json`), `-d/--data` (raw bytes), `-F/--form NAME=VALUE` (repeatable)
and `--file NAME=PATH` (repeatable upload; form fields switch to
`multipart/form-data` when it is present). `--json`, `-d` and `-F`/`--file` are
mutually exclusive apart from `-F` + `--file`. `--json` and `-d` accept `@FILE`
to read a file and `-` to read stdin. `-H 'Name: value'` adds a request header
and may be repeated.

Raw TCP and DNS are exposed too. `--tcp HOST:PORT` opens a circuit stream,
sends `-d` (or nothing) and prints every byte received until the peer closes or
`--timeout` expires; `-o` writes those bytes to a file and `--max-bytes` caps
them. `--resolve NAME` looks the name up through an exit relay, prints one
address per line and may be repeated:

```bash
python -m torv3 --tcp example.com:80 -d $'GET / HTTP/1.0\r\nHost: example.com\r\n\r\n' \
    --allow-clearnet -o reply.bin
python -m torv3 --tcp duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:80 -d @request.bin -o reply.bin
python -m torv3 --resolve example.com
python -m torv3 --resolve example.com --resolve duckduckgo.com -o dns.txt
```

`--tcp` and `--resolve` replace the positional URL and reject the HTTP-only
flags (`-X`, `--json`, `-F`, `--file`, `-H`); `-d` is the payload in `--tcp`
mode. Both accept `--timeout`, `--cache` and `--allow-clearnet` (`--tcp`
clearnet targets need the opt-in, `.onion` targets do not).

## API

`TorClient.request(url, follow_redirects=False, *, allow_clearnet=False, timeout=45.0, max_bytes=8*1024*1024, max_redirects=5, client_auth_key=None)`

Returns:

```python
{
    "status": 200,                     # int, 0 if no valid HTTP response
    "headers": {"content-type": ["text/html"]},  # lower-case names, list values
    "body": b"...",                    # bytes
    "url": "http://...",               # URL that actually produced the body
}
```

- `follow_redirects=False` returns the 3xx response untouched.
- Redirect targets are re-checked against the clearnet policy. An onion page
  cannot redirect the request to the clearnet unless `allow_clearnet=True`.
- `timeout` is the per-operation budget (circuit build, descriptor fetch,
  HTTP read). A full onion request can use several of these budgets. Expect roughly 3-5 s
  for a cached clearnet request and 40-90 s for an onion request (the first one
  also builds the HSDir microdescriptor cache).
- `max_bytes` bounds the buffered response body.
- `TorError` subclasses report protocol, directory, network, onion, and stream
  failures. No internal relay address is included in the message text.

`fetch(url, ...)` is a one-shot wrapper that creates a client with the default
cache.

### Every HTTP method, bodies and uploads

`TorClient` only sends `GET`. `TorHTTPClient` is a subclass of it that reuses
the consensus, circuit, introduction and rendezvous code unchanged and adds a
body-carrying request path with every HTTP verb, so registration, heartbeat,
result-report and upload endpoints on an onion service work the same way `GET`
does. The old name `TorPostClient` is kept as an alias.

```python
from torv3 import TorHTTPClient

client = TorHTTPClient.create()

# Registration / heartbeat / results: a JSON body.
client.post("http://svc.onion/register", json={"node": "n1", "key": "..."}, timeout=90)
client.post("http://svc.onion/heartbeat", json={"node": "n1", "ts": 1700000000}, timeout=90)
client.post("http://svc.onion/results", json={"job": 7, "ok": True}, timeout=90)

# Uploads: multipart, optionally with plain form fields.
with open("results.bin", "rb") as handle:
    client.post(
        "http://svc.onion/upload",
        data={"job": "7"},
        files={"dump": ("results.bin", handle, "application/octet-stream")},
        timeout=120,
    )

# Form-encoded, raw bytes, or any method with a body.
client.post("http://svc.onion/login", data={"user": "u", "pass": "p"})
client.send("PUT", "http://svc.onion/state", b'{"cursor": 42}',
            headers={"Content-Type": "application/json"})
```

`post(url, *, json=None, data=None, files=None, headers=None, follow_redirects=False, allow_clearnet=False, timeout=45.0, max_bytes=8*1024*1024, max_redirects=5, client_auth_key=None)`

- `json=` is sent as `application/json`; `data=` as bytes/str unchanged, or
  form-encoded when it is a mapping or a sequence of pairs; `files=` as
  `multipart/form-data` (values may be `bytes`, `(filename, data)`,
  `(filename, data, content_type)` or an open file object). `json=` cannot be
  combined with the other two.
- `headers=` are merged case-insensitively over the defaults, so a custom
  `Content-Type` or `Authorization` replaces the built-in one instead of
  duplicating it. `Content-Length` is set from the body (0 for an empty
  `POST`/`PUT`/`PATCH`), and CR/LF in a path or header value raises `TorError`.
- `follow_redirects=True` re-sends the body on `307`/`308` and switches to a
  bodyless `GET` on `301`/`302`/`303`, dropping `Content-Type`/
  `Content-Length`. Redirect targets are re-checked against the clearnet policy.
- The response mapping, timeouts, `max_bytes`, onion descriptor caching and
  client-authorization handling are the same as `TorClient.request`.
- Every verb takes the same body arguments: `get`, `post`, `put`, `patch`,
  `delete`, `head`, `options`, plus `send(method, url, body, ...)` for anything
  else. `HEAD` and the `204`/`304` statuses stop reading at the response
  headers instead of waiting for a body that never arrives.

### Raw TCP streams

`TorClient.connect` opens a byte stream through a circuit. Clearnet hosts go
out through an `Exit` relay; `.onion` hosts run the descriptor → introduction →
rendezvous flow first, exactly as HTTP does. The returned `TorSocket` owns its
circuit and closes it with the socket.

```python
from torv3 import TorClient

client = TorClient.create()

with client.connect("example.com", 80, allow_clearnet=True, timeout=45) as sock:
    sock.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
    reply = sock.recv_all(limit=4096)

print(reply.split(b"\r\n", 1)[0])   # b'HTTP/1.1 200 OK'
```

`TorSocket` provides `sendall`, `send`, `recv`, `recv_all(limit=None)`,
`settimeout`, `close` and context-manager use. `recv` follows `socket`
semantics: `b""` at end of stream, `TimeoutError` when the timeout expires, and
`TorStreamError` for a `RELAY_END` failure with the reason named (`connection
refused`, `connection reset`, `no route`, ...). Onion streams need no
`allow_clearnet`.

### DNS, and why there is no UDP

Tor relays forward TCP streams and hostname lookups only. The datagram commands
(16..18) are reserved for prop339 and are not deployed, so UDP cannot be
tunnelled through a circuit: this package offers no UDP API rather than a fake
one. Name resolution through an exit relay is supported, which is the usual
reason an application wants UDP in the first place:

```python
client.resolve("example.com")                 # ['104.20.23.154', '2606:4700:10::ac42:93f3']
client.resolve("1.0.0.127.in-addr.arpa")      # reverse lookup
```

`resolve` returns IPv4 and IPv6 answers and raises `TorError` when the exit
reports a transient or nontransient resolution failure.

## What it does

1. Downloads the microdescriptor consensus from the directory authorities,
   verifies a majority of authority RSA signatures against pinned
   fingerprints, and verifies the validity window. Microdescriptors are
   fetched lazily for the few relays a circuit actually uses; the first onion
   lookup preloads the HSDir microdescriptors once and keeps them beside the
   consensus cache.
2. Builds a TLS link to an entry guard, negotiates link protocol 4, checks the
   relay's link certificate against its consensus ed25519 identity, and sends
   `NETINFO`.
3. Creates a circuit with `CREATE2`/ntor, extends it with
   `RELAY_EXTEND2`, and keeps per-hop AES-CTR and SHA-1 relay digests plus
   circuit/stream SENDME windows.
4. For clearnet, opens a stream to the destination through an `Exit` relay and
   speaks HTTP/1.0. HTTPS is negotiated end-to-end inside the circuit and the
   clearnet certificate is verified normally.
5. For onions, computes the blinded key and subcredential, fetches and
   verifies the descriptor from the responsible HSDirs, decrypts both layers,
   builds `INTRODUCE1` with hs-ntor, establishes a rendezvous point, completes
   `RENDEZVOUS2`, adds the end-to-end layer, and sends HTTP over it. Onion TLS
   certificates are accepted because the onion address authenticates the
   service.

## Security notes

- Consensus and descriptor signatures are verified; relays without an ntor
  onion key are not used.
- Entry guards are persisted in `guards.json` next to the consensus cache.
- The cache stores raw signed documents and re-verifies them on every load.
- Response bodies are buffered in memory and capped by `max_bytes`.
- HTTPS to clearnet destinations uses the system CA store. Onion HTTPS uses
  the onion address as the authentication root, matching Tor Browser.
- This is a client, not an anonymity guarantee: traffic analysis, malicious
  exits for plain HTTP, and application-level leaks are outside its scope.

## Tests

```bash
python -m unittest discover -s tests -v
python tests/live_fetch.py      # network required; onion fetch is slow
```

`tests/test_vectors.py` holds the protocol and crypto vectors,
`tests/test_http_and_streams.py` covers request building, every verb, the
HEAD/204 short-circuit, redirect rules, `TorSocket` and `RELAY_RESOLVED`
parsing, and `tests/test_cli.py` covers the command-line flags; all of them run
offline against fake circuits.

The offline test vectors pass on CPython 3.12.8 with `cryptography` 50.0.2.
Live measurements below were taken on CPython 3.14.7 with `cryptography` 50.0.2:
cold consensus bootstrap 3.5 s, cached bootstrap 0.19 s, clearnet `example.com`
HTTP 200 in 3.6 s, redirect-following to HTTPS HTTP 200, and the DuckDuckGo v3
onion HTTP 200 (233,638 bytes) in 76.5 s.
