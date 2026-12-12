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
- [`aiortc`](https://pypi.org/project/aiortc/) and
  [`kcp`](https://pypi.org/project/kcp/) (optional) for the embedded
  Snowflake transport. No pluggable-transport binary is required or launched.
- [`requests`](https://pypi.org/project/requests/) (optional) for the
  `requests.Session` adapter; the `urllib` opener needs only the standard
  library.

Install with [uv](https://docs.astral.sh/uv/) (the interpreter is pinned to
3.12.8 in `.python-version`, so `uv` picks it up automatically):

```bash
cd torv3py
uv venv                  # CPython 3.12.8
uv pip install -e .
uv pip install -e '.[snowflake]'   # optional embedded Snowflake support
uv pip install -e '.[requests]'    # optional requests.Session adapter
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

### Circuit reuse and isolation

After bootstrap the client starts one background generic exit-circuit build.
The next unkeyed clearnet request can take that warm circuit; explicit
isolation keys and onion requests never do, so keyed isolation is unchanged.
A controlled local-Snowflake run measured a cold request at 7.30 s and the
warm prebuilt request at 1.24 s.

Building a 3-hop circuit costs seconds, so circuits and their HTTP streams are
reused: a second request to the same destination skips both the build and the
`RELAY_BEGIN` round trip. Reuse is keyed by an isolation string that defaults
to `scheme://host:port`.

```bash
python -m torv3 --isolation job-42 -X POST --json '{"state": "ok"}' http://svc.onion/beat
python -m torv3 --no-reuse http://svc.onion/once      # fresh circuit + stream
python -m torv3 -v http://svc.onion/status            # per-phase timings + pool stats
```

* `--isolation KEY` - requests with the same key share a circuit; different
  keys never do. Passing `--isolation ''` forces a fresh circuit.
* `--no-reuse` - disable pooling entirely (HTTP/1.0, `Connection: close`).
* `-v/--verbose` - print `bootstrap`, `circuit`, `stream`, `resolve`, `http`
  and `rendezvous` (descriptor fetch + introduction + rendezvous) timings plus
  `builds`/`reuses`/`evictions`/`open` for the pool.
* `--padding` - send `VPADDING` cells while waiting on a circuit, blurring idle
  timing (recipients ignore them per tor-spec).
* `--version` - print the installed version.

### Exit selection and retries

Streams go through an exit whose published policy (the `p`/`p6` summaries in
its microdescriptor) admits the target port; IPv6 targets only use exits that
advertise IPv6 exiting. If an exit refuses or times out, the stream is retried
on another exit:

```bash
python -m torv3 -v --exit-attempts 5 https://example.com/
```

`RELAY_END` reasons are classified: `MISC`, `CONNECTREFUSED`, `TIMEOUT`,
`NOROUTE`, `HIBERNATING`, `INTERNAL`, `RESOURCELIMIT` and `CONNRESET` try
another exit; `RESOLVEFAILED`, `EXITPOLICY`, `NOTDIRECTORY` and `TORPROTOCOL`
fail immediately. Retries are bounded by `--exit-attempts` and back off
(0.2 s, 0.4 s, ...); `-v` prints each retry with the exit and reason. Policy
summaries are cached with the consensus, so after the first lookup selection
needs no extra fetch.

A build can also fail before any stream exists. When a relay refuses the TCP
link to its ORPort, the client charges the failure to that relay and rebuilds
the circuit without it, up to `--exit-attempts` times, instead of failing the
request. A refused entry guard is retired, so later circuits do not pick it
again. The same rule covers `.onion` targets: an introduction circuit whose
introduction point refuses TCP moves on to the next point in the descriptor
without spending one of the three introduction attempts, and a rendezvous
circuit whose relay refuses TCP is rebuilt with a different rendezvous relay.
A relay that simply cannot be reached on any path is dropped from the attempt,
not retried.

### SOCKS5 listener

`--socks-port PORT` serves SOCKS5 (RFC 1928) instead of making a request, so
any SOCKS-aware client can use these circuits. `--socks-host` defaults to
`127.0.0.1`; `--allow-clearnet` controls whether non-onion targets are allowed.

```bash
python -m torv3 --socks-port 9050 --allow-clearnet
curl --socks5-hostname 127.0.0.1:9050 http://example.com/
curl --socks5-hostname 127.0.0.1:9050 http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/
ssh -o ProxyCommand='nc -x 127.0.0.1:9050 %h %p' user@example.com
```

No-auth clients get a fresh circuit per connection; `user:pass` credentials are
accepted and the username becomes the isolation key (`socks:<user>`), so
clients with different credentials never share a circuit. `UDP ASSOCIATE` is
refused (reply `0x07`): Tor forwards TCP streams and hostname lookups only.

### Bridges and embedded Snowflake

A bridge replaces the entry guard, so a censored network has a reachable first
hop. Bridge lines are accepted from the command line or a `bridges.txt`-style
file; the transport runs inside this process, never as a child binary:

```bash
python -m torv3 --snowflake https://example.com/ --allow-clearnet
python -m torv3 --bridge 'Bridge 192.0.2.10:443 4C17FB532E20B2A8AC199441ECD2B0177B39E4B1' \
    --allow-clearnet https://example.com/
python -m torv3 --bridges ~/.config/torv3/bridges.txt --allow-clearnet https://example.com/
# WebTunnel directly, or as a fallback after a Snowflake failure
python -m torv3 --bridge 'webtunnel 192.0.2.10:443 4C17FB532E20B2A8AC199441ECD2B0177B39E4B1 url=https://example.com/secret' \
    --allow-clearnet https://example.com/
python -m torv3 --snowflake \
    --bridge 'webtunnel 192.0.2.10:443 4C17FB532E20B2A8AC199441ECD2B0177B39E4B1 url=https://example.com/secret' \
    --allow-clearnet https://example.com/
# discover a current WebTunnel line when none was supplied
python -m torv3 --discover-webtunnel https://example.com/ --allow-clearnet
python -m torv3 --discover-webtunnel --bridge-source moat \
    https://example.com/ --allow-clearnet
```

`--bridge` may be repeated and `--bridges FILE` reads one line per bridge
(`#` comments and blank lines are ignored). A bridge line needs its 40-hex
fingerprint: the client fetches the bridge's own descriptor with
`CREATE_FAST`/`BEGIN_DIR`, verifies its RSA and Ed25519 signatures, and pins it
to that fingerprint. Once a bridge is usable, authority certificates, the
consensus and microdescriptors are fetched through the bridge first (falling
back to a direct directory connection), and every circuit uses the bridge as
its guard. If the bridge cannot answer a directory request, the ordinary
direct path still works.

Supported transports are the ones implemented in Python:

* `direct` / no transport name - a plain TCP bridge.
* `snowflake` - WebRTC through the Snowflake broker (`aiortc`), then the
  current Turbo Tunnel session: the required token and client ID, encapsulated
  KCP packets, and the smux stream used for the Tor link protocol. WebRTC needs
  UDP egress and a working STUN path; if the network blocks UDP, the connection
  cannot be established.
* `webtunnel` - TLS and a WebSocket-style HTTP/1.1 Upgrade to a secret HTTPS
  URL. After the `101 Switching Protocols` response the connection carries raw
  Tor link bytes, not WebSocket frames. The URL host is the fronting web
  server; the bridge-line fingerprint authenticates the Tor bridge, while the
  web server certificate is checked normally against the system trust store.
  This transport uses TCP/443 and the standard library, so it works on
  UDP-blocked networks and needs no external binary.

When a WebTunnel bridge is configured together with Snowflake, Snowflake is
preferred and WebTunnel is retried automatically if the WebRTC data path fails.
The failed Snowflake bridge is skipped for the rest of that client instance.

`--discover-webtunnel` fetches one current WebTunnel line from Tor's bridge
distributors when no `--bridge` or `--bridges` line was supplied. It tries the
Moat Circumvention Settings endpoint first (`--bridge-source moat` forces it),
then the HTTPS BridgeDB page (`--bridge-source bridgedb`), and reports both
sources if neither returns a usable line. `--discovery-timeout SECONDS` bounds
the request. Discovery is a direct HTTPS connection to
`bridges.torproject.org`, so it only helps if that host is reachable; otherwise
the error names the failed source and the client creates no partial bridge
configuration. Explicit bridge lines always win, and discovered lines are used
in memory only: they are not written to the repo, a cache, or logs. A real
WebTunnel bridge line is a secret; `tests/live_webtunnel.py` runs only
when `TORV3_WEBTUNNEL_BRIDGE` contains one. To exercise discovery and a full
`example.com` fetch without a supplied line, opt in explicitly:

```bash
TORV3_LIVE_WEBTUNNEL_DISCOVERY=1 python tests/live_webtunnel_discovery.py
TORV3_LIVE_WEBTUNNEL_DISCOVERY=1 TORV3_BRIDGE_DISCOVERY_SOURCE=moat \
    python tests/live_webtunnel_discovery.py
```

The live discovery script uses a temporary cache, never prints a bridge line,
and prints `SKIP`/exits 0 when the bridge distributors or Tor network are
unreachable.

```python
from torv3 import TorClient, discover_webtunnel_bridges

bridge = discover_webtunnel_bridges("auto", timeout=15)[0]
client = TorClient.create(bridges=[bridge])

# Or supply a bridge line yourself:
from torv3 import BridgeLine, parse_bridge_line

client = TorClient.create(bridges=[parse_bridge_line(
    'Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 '
    'url=https://snowflake-broker.torproject.net/')])
response = client.request('https://example.com/', allow_clearnet=True)
```

Other transports (for example `obfs4`) are refused with an explanatory error:
they require an external `obfs4proxy` binary, which this client deliberately
does not run. Bridge lines and their fingerprints are secrets; keep the file
mode private when using `--bridges`.

The bridge descriptor, authority certificates, consensus and microdescriptors
all travel over one persistent bridge connection and one `CREATE_FAST`
circuit. Data circuits also share a per-bridge link through a cell router, so
two concurrent circuits do not open two Snowflake/WebTunnel transports. A
failed bridge is excluded, its verified descriptor is dropped from
`bridges.json`, and the circuit is retried on the next configured bridge.
Descriptors expire after six hours and are fetched again after a bridge
rejection. A descriptor that verifies is cached in `bridges.json` next to the
consensus cache, so restarting a client with the same bridge line does not
fetch it again. Directory documents are re-verified when loaded; the
transport/circuit is only opened when a document actually needs to be fetched.

### Consensus diffs and HSDir spread

Consensus refreshes send `X-Or-Diff-From-Consensus` with the SHA3-256 digest
of the signed part of the consensus already held. If an authority answers with
a limited ed-style diff, the client applies it, checks the from/to digests and
signatures, and falls back to a full consensus download if anything is wrong.
A `304 Not Modified` means the cached consensus is current, so it is re-verified
and kept instead of being downloaded again. This keeps a periodic refresh to a
few hundred kilobytes instead of several megabytes.

Onion descriptor lookups query the responsible HSDirs for each replica
concurrently. An answer only counts once its signature, MACs and introduction
points validate, so a slow or hostile HSDir cannot replace a good descriptor;
answers older than a revision already accepted are skipped, and the first valid
answer ends the search. The HSDirs' microdescriptors are fetched in one batch
before their circuits are built. Verified public descriptors are cached in
memory and in `onions.json` beside the consensus; a descriptor read back from
disk is decrypted and signature-checked again before use. Client-auth
descriptors stay in memory only and are never written to disk.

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

### Streaming, compression and cookies

`request()` buffers the body, which is fine for pages but wrong for large
files. `open()`/`iter_body()` read it incrementally, honouring
`Content-Length` and chunked framing, and decompress as they go:

```python
response = client.open("https://example.com/big.tar.gz", allow_clearnet=True)
print(response.status, response.content_length, response.headers)
with open("big.tar", "wb") as handle:
    for chunk in response.iter_body():
        handle.write(chunk)
response.close()      # a completed response returns to the keep-alive cache
```

`download(url, path, resume=True, progress=cb)` writes to disk without buffering:
an existing file becomes a `Range: bytes=<size>-` request, a `206` appends, and
a server that ignores the range restarts the file. `progress(written, total)` is
called as chunks land; `total` is `None` when the framing gives no length, and
also for a compressed body, where `Content-Length` counts compressed bytes while
`written` counts decoded ones.

- Requests advertise `Accept-Encoding: gzip, deflate` (plus `br` when a brotli
  module is installed); the buffered and streaming paths both decode it.
- Buffered responses gain `"text"` (decoded with the `Content-Type` charset or
  an HTML `<meta charset>`, else UTF-8) and `"charset"`.
- `client.cookies` is a session `CookieJar`: `Set-Cookie` is stored per host and
  sent back to it, so multi-step flows work across requests and redirects.
  `TorClient(use_cookies=False)` disables it.

CLI: `-o FILE` streams a `GET` to `FILE` instead of buffering, `--resume`
continues an interrupted download, and `-v` prints MiB progress.

### `requests` and `urllib`

Use a `TorClient` as a normal `requests` transport. The adapter maps timeouts,
`urllib3`-style connection failures, and redirect/cookie handling onto the
host library; the client's circuit pool and onion paths are used unchanged.

```python
import requests
from torv3 import TorClient
from torv3.adapters import TorAdapter

client = TorClient.create()
session = requests.Session()
session.mount("http://", TorAdapter(client))
session.mount("https://", TorAdapter(client))

response = session.get(
    "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/"
)
print(response.status_code, len(response.content))
```

Clearnet is allowed by default in the adapter (the adapter replaces a proxy;
pass `allow_clearnet=False` to restrict it to onion services). Redirects are
returned to `requests` and followed by the session, so its redirect history,
cookies and `response.url` behave normally. Bodies are read lazily: with
`stream=True`, `iter_content()`, `response.raw.read()` and early `close()` all
work without buffering the whole download. A decoded `Content-Encoding` is
removed from the visible headers, along with the compressed `Content-Length`.

For `urllib`, build an opener with the same client:

```python
from torv3.adapters import build_tor_opener

opener = build_tor_opener(TorClient.create())
with opener.open("https://example.com/", timeout=30) as response:
    print(response.status, response.read()[:100])
```

The opener uses the normal `urllib` redirect and cookie processors. Network
failures surface as `urllib.error.URLError` and non-2xx statuses as
`urllib.error.HTTPError`, matching the standard library. The `requests` half
needs `pip install 'torv3[requests]'`; the `urllib` half is standard-library
only and streams from the same raw reader.

### Concurrent batch fetches

`fetch_many(urls, workers=4, **request_kwargs)` runs requests on a thread pool
over the circuit pool and returns one result per URL, in input order:

```python
results = client.fetch_many(urls, workers=4, allow_clearnet=True)
for item in results:
    if item["error"]:
        print(item["url"], "failed:", item["error"])
    else:
        print(item["url"], item["response"]["status"])
```

A failing URL does not abort the batch. `await client.fetch_many_async(urls)`
runs the same work off the event loop.

Thread-safety: the client, pool and cookie jar can be shared between threads.
Distinct targets get distinct circuits, and cell I/O on a shared circuit is
serialized, so concurrent requests to one host use parallel streams whose reads
take turns; `workers` also caps how many circuits one host builds at once.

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

1. Downloads the microdescriptor consensus from the directory authorities
   (or through a bridge), verifies a majority of authority RSA signatures
   against pinned fingerprints, and verifies the validity window. Refreshes
   request a consensus diff and apply it after digest and signature checks;
   microdescriptors are fetched lazily for the few relays a circuit actually
   uses; the first onion lookup preloads the HSDir microdescriptors once and
   keeps them beside the consensus cache. Onion descriptors are fetched from
   several HSDirs concurrently and only accepted once they decrypt and verify;
   public descriptors are cached on disk and re-verified when a later client
   loads them.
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

## Hosting a v3 onion service

`torv3.service` can also publish and host a service. It persists the identity
and descriptor-signing seeds, publishes the descriptor to the responsible
HSDirs, maintains introduction points, handles `INTRODUCE2`, completes the
hs-ntor rendezvous, and forwards the resulting stream to a local TCP port.

```python
from torv3 import TorClient
from torv3.service import TorOnionService

client = TorClient("consensus.json").bootstrap()
service = TorOnionService(
    client, "127.0.0.1", 8080, service_dir="/var/lib/torv3/my-service"
).start()
print(service.hostname)
# ... service runs in background threads ...
service.stop()
```

The service directory holds `identity.key`, `signing.key` and `hostname`; the
key files are mode `0600`. Back up the identity seed: it determines the onion
address. Client authorization, introduction proof-of-work, vanguards and
OnionBalance are not implemented. See `docs/onion-service.md` for the full
protocol coverage and threat model.

## Security notes

- Consensus and descriptor signatures are verified; relays without an ntor
  onion key are not used.
- Entry guards are persisted in `guards.json` next to the consensus cache.
- Bridges are pinned by the fingerprint in their bridge line; their descriptors
  are verified before being used, and a bridge is never shared with a circuit
  that did not ask for one.
- The cache stores raw signed documents and re-verifies them on every load.
  Consensus diffs are only applied when their from/to SHA3-256 digests match.
- `request()` buffers a response in memory and caps it with `max_bytes`;
  `open()`/the adapters stream it and enforce the same cap incrementally.
- HTTPS to clearnet destinations uses the system CA store. Onion HTTPS uses
  the onion address as the authentication root, matching Tor Browser.
- This is a client, not an anonymity guarantee: traffic analysis, malicious
  exits for plain HTTP, and application-level leaks are outside its scope.

## Tests

```bash
python -m unittest discover -s tests -v
python tests/live_fetch.py      # network required; onion fetch is slow
python tests/live_onion_service.py  # host and reach a v3 service end to end
TORV3_LIVE_SWEEP=1 python tests/live_sweep.py   # full API/CLI/SOCKS sweep
TORV3_LIVE_SNOWFLAKE=1 python tests/live_snowflake.py
```

`tests/test_snowflake_loopback.py` runs a real `aiortc` broker/proxy loopback
over local UDP and exercises the raw `SnowflakeStream` data channel; it skips
when `aiortc` is absent or loopback UDP is unavailable. The opt-in Snowflake
live check needs outbound UDP and a UDP-capable runner; without one it exits
cleanly with `SKIP`, and its WebRTC timeout reports the ICE state and whether
local candidates were gathered instead of a generic timeout. A live run on a
UDP-capable CentOS host, with a local Snowflake proxy, returned
`HTTP 200 (577 bytes)` through the bridge. The managed cloud VM used for the
rest of the testing cannot bind or send UDP (`PermissionError`), so it cannot
run a remote Snowflake proxy or client.

`tests/test_vectors.py` holds the protocol and crypto vectors,
`tests/test_http_and_streams.py` covers request building, every verb, the
HEAD/204 short-circuit, redirect rules, `TorSocket` and `RELAY_RESOLVED`
parsing, and `tests/test_cli.py` covers the command-line flags; all of them run
offline against fake circuits.

The offline suite is 385 tests and passes on CPython 3.12.8 with `cryptography`
50.0.2 (`requests` 2.34.2 is installed for the adapter tests). CI runs `ruff`
over `torv3`, `tests` and `fuzz`, and `mypy` over `torv3`;
`.github/workflows/ci.yml` runs the offline suite, lint/type checks and a short
Atheris campaign, `.github/workflows/fuzz.yml` runs a longer weekly campaign,
and `.github/workflows/live.yml` runs the live checks nightly with retries. The
fuzz harness is in `fuzz/fuzz_parsers.py` (`--smoke` needs no Atheris).
Live measurements below were taken on CPython 3.12.8: cold consensus bootstrap
3.3 s, a `304` refresh 1.2 s, clearnet `example.com` HTTP 200, and the
DuckDuckGo v3 onion HTTP 200 (224,949 bytes) in 41.6 s. Using an ordinary
reachable relay as a bridge, the descriptor was fetched and verified in 1.6 s,
all four directory documents shared one bridge session, the consensus was
bootstrapped through it in 4.5 s, and `example.com` returned HTTP 200 through
it. A restarted client loaded the cached descriptor in 1 ms without opening a
connection. The Snowflake broker exchange and full Turbo Tunnel were exercised live from a
UDP-capable CentOS host with a local Snowflake proxy: the bridge carried
`example.com` with HTTP 200 (577 bytes). The cloud build environment blocks
UDP, so a remote Snowflake proxy cannot run there.
The `requests` adapter returned 200/577 bytes in 5.4 s and the urllib adapter
200/577 bytes in 0.3 s through live exit circuits.

## Circuit pool and SOCKS from Python

```python
from torv3 import Socks5Server, TorHTTPClient

client = TorHTTPClient.create(reuse_circuits=True, padding=False)
client.request("http://svc.onion/status", isolation_key="worker-1")
print(client.pool.stats())            # builds / reuses / evictions / open
print(client.timings)                 # per-phase seconds
client.close()

server = Socks5Server(client, port=9050, allow_clearnet=False)
server.start()                        # returns (host, port)
server.serve_forever()                # Ctrl-C / server.stop() to end
```

`CircuitPool` is exported too, so a longer-lived program can share circuits
between clients with its own keys. `TorSocket` accepts `on_close=`: a pooled
socket hands its circuit back instead of destroying it.
