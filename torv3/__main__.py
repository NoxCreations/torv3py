"""Command-line entry point: HTTP, raw TCP, and DNS over Tor."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .bridge_discovery import BRIDGE_SOURCES, discover_webtunnel_bridges
from .bridges import default_snowflake_bridge, load_bridges, parse_bridge_line
from .circuit import format_addr_port
from .errors import TorBridgeDiscoveryError, TorStreamError
from .post import TorHTTPClient
from .socks import Socks5Server
from .stream import REASON_DONE, REASON_TIMEOUT

# Flags that only make sense for one of the three modes.
_MODE_FLAGS = (
    ("json", "--json"),
    ("data", "--data"),
    ("form", "--form"),
    ("file", "--file"),
    ("method", "--method"),
    ("header", "--header"),
)


def _read_source(value: str, label: str) -> bytes:
    """Return the bytes for a literal, ``@FILE`` or ``-`` (stdin) argument."""
    if value == "-":
        return sys.stdin.buffer.read()
    if value.startswith("@"):
        path = value[1:]
        try:
            with open(path, "rb") as handle:
                return handle.read()
        except OSError as exc:
            raise ValueError(f"cannot read {label} from {path}: {exc}") from exc
    return value.encode()


def _parse_pairs(values: list[str], label: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise ValueError(f"{label} expects NAME=VALUE, got {item!r}")
        name, value = item.split("=", 1)
        if not name:
            raise ValueError(f"{label} needs a field name, got {item!r}")
        pairs[name] = value
    return pairs


def _parse_headers(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in values:
        if ":" not in item:
            raise ValueError(f"--header expects 'NAME: VALUE', got {item!r}")
        name, value = item.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"--header needs a header name, got {item!r}")
        headers[name] = value.strip()
    return headers


def _parse_uploads(values: list[str]) -> dict[str, tuple[str, bytes, str]]:
    files: dict[str, tuple[str, bytes, str]] = {}
    for item in values:
        if "=" not in item:
            raise ValueError(f"--file expects NAME=PATH, got {item!r}")
        name, path = item.split("=", 1)
        if not name or not path:
            raise ValueError(f"--file expects NAME=PATH, got {item!r}")
        try:
            with open(path, "rb") as handle:
                payload = handle.read()
        except OSError as exc:
            raise ValueError(f"cannot read upload {path}: {exc}") from exc
        files[name] = (os.path.basename(path), payload, "application/octet-stream")
    return files


def _split_target(parser: argparse.ArgumentParser, value: str) -> tuple[str, int]:
    """Split ``HOST:PORT`` (``[v6]:port`` allowed) into a host and a port."""
    host, separator, port_text = value.rpartition(":")
    if not separator or not host or not port_text:
        parser.error(f"--tcp expects HOST:PORT, got {value!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        port = int(port_text)
    except ValueError:
        parser.error(f"--tcp expects a numeric port, got {port_text!r}")
    if not 0 < port < 65536:
        parser.error(f"--tcp port must be between 1 and 65535, got {port}")
    return host, port


def _reject_mode_flags(
    parser: argparse.ArgumentParser, args: argparse.Namespace, allowed: tuple[str, ...]
) -> None:
    for attribute, flag in _MODE_FLAGS:
        if attribute in allowed:
            continue
        if getattr(args, attribute):
            parser.error(f"{flag} only applies to HTTP requests")


def _write_output(payload: bytes, output: str | None) -> None:
    if output:
        with open(output, "wb") as handle:
            handle.write(payload)
    else:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()


def _download_progress(args: argparse.Namespace):
    """Progress callback for ``--output``: one line per MiB under ``-v``."""
    if not args.verbose:
        return None
    state = {"next": 1024 * 1024}

    def report(written: int, total: int | None) -> None:
        if written < state["next"] and not (total is not None and written >= total):
            return
        label = f"{written}/{total}" if total is not None else f"{written}"
        print(f"torv3: downloaded {label} bytes", file=sys.stderr)
        state["next"] = written + 1024 * 1024

    return report


def _report_timings(client: TorHTTPClient, args: argparse.Namespace) -> None:
    if not args.verbose:
        return
    for note in getattr(client, "retry_notes", []):
        print(
            f"torv3: exit {note['exit']} failed ({note['reason']}); "
            f"retried {note['host']}:{note['port']} (attempt {note['attempt']})",
            file=sys.stderr,
        )
    for note in getattr(client, "bridge_notes", []):
        print(f"torv3: bridge: {note}", file=sys.stderr)
    for name, seconds in client.timings.items():
        print(f"torv3: {name}: {seconds:.2f}s", file=sys.stderr)
    pool = getattr(client, "pool", None)
    if pool is not None:
        stats = pool.stats()
        summary = ", ".join(f"{key}={value}" for key, value in stats.items())
        print(f"torv3: pool: {summary}", file=sys.stderr)


def _make_client(parser: argparse.ArgumentParser, args: argparse.Namespace) -> TorHTTPClient:
    bridges = []
    try:
        for line in args.bridge:
            bridges.append(parse_bridge_line(line))
        if args.bridges:
            bridges.extend(load_bridges(args.bridges))
        if getattr(args, "discover_webtunnel", False) and not bridges:
            bridges.extend(
                discover_webtunnel_bridges(
                    getattr(args, "bridge_source", "auto"),
                    timeout=getattr(args, "discovery_timeout", 15.0),
                )
            )
    except ValueError as exc:
        parser.error(str(exc))
    except TorBridgeDiscoveryError as exc:
        parser.error(f"WebTunnel bridge discovery failed: {exc}")
    except Exception as exc:  # noqa: BLE001 - bridge lines are user input
        parser.error(str(exc))
    if args.snowflake and not any(bridge.method == "snowflake" for bridge in bridges):
        # Keep a supplied WebTunnel (or other) bridge after Snowflake so a
        # failed WebRTC connection can fall back to it.
        bridges.insert(0, default_snowflake_bridge())
    return TorHTTPClient.create(
        args.cache,
        reuse_circuits=not args.no_reuse,
        padding=args.padding,
        exit_attempts=args.exit_attempts,
        bridges=bridges or None,
    )


def _run_resolve(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    client = _make_client(parser, args)
    answers: list[str] = []
    status = 0
    for name in args.resolve:
        try:
            answers.extend(
                client.resolve(
                    name, timeout=args.timeout, isolation_key=args.isolation
                )
            )
        except KeyboardInterrupt:
            return 130
        except Exception as exc:  # noqa: BLE001 - CLI reports the concrete failure
            print(f"torv3: {exc}", file=sys.stderr)
            status = 1
    text = "".join(f"{answer}\n" for answer in answers).encode()
    _write_output(text, args.output)
    _report_timings(client, args)
    client.close()
    return status


def _run_tcp(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    host, port = _split_target(parser, args.tcp)
    payload = b""
    if args.data is not None:
        try:
            payload = _read_source(args.data, "--data")
        except ValueError as exc:
            parser.error(str(exc))

    client = _make_client(parser, args)
    try:
        sock = client.connect(
            host,
            port,
            allow_clearnet=args.allow_clearnet,
            timeout=args.timeout,
            isolation_key=args.isolation,
        )
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI reports the concrete failure
        print(f"torv3: {exc}", file=sys.stderr)
        _report_timings(client, args)
        client.close()
        return 1

    received = bytearray()
    status = 0
    try:
        if payload:
            sock.sendall(payload)
        while len(received) < args.max_bytes:
            try:
                chunk = sock.recv()
            except TimeoutError:
                break
            except TorStreamError as exc:
                # A relay-reported stream timeout is how an exit often ends a
                # stream whose peer already closed; other reasons keep the error.
                if exc.reason in (REASON_DONE, REASON_TIMEOUT):
                    break
                print(f"torv3: {exc}", file=sys.stderr)
                status = 1
                break
            if not chunk:
                break
            received += chunk
    except KeyboardInterrupt:
        return 130
    finally:
        sock.close()

    _write_output(bytes(received[: args.max_bytes]), args.output)
    print(f"\nTCP {format_addr_port(host, port)} ({len(received)} bytes)", file=sys.stderr)
    _report_timings(client, args)
    client.close()
    return status


def _run_socks(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    client = _make_client(parser, args)

    def announce(host: str, port: int) -> None:
        scope = "clearnet allowed" if args.allow_clearnet else ".onion only"
        print(
            f"torv3: SOCKS5 listening on {host}:{port} ({scope}); Ctrl-C to stop",
            file=sys.stderr,
        )

    server = Socks5Server(
        client,
        host=args.socks_host,
        port=args.socks_port,
        allow_clearnet=args.allow_clearnet,
        timeout=args.timeout,
        on_listen=announce,
    )
    try:
        server.start()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        client.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="torv3",
        description=(
            "Fetch a URL through Tor without tor, SOCKS, or a proxy. Any HTTP "
            "method, body, form or file upload works over clearnet and .onion; "
            "--tcp opens a raw stream and --resolve looks a name up via an exit."
        ),
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="http(s) URL, including .onion addresses (omit with --tcp/--resolve)",
    )
    parser.add_argument(
        "--tcp",
        default=None,
        metavar="HOST:PORT",
        help="open a raw TCP stream through a circuit instead of HTTP",
    )
    parser.add_argument(
        "--resolve",
        action="append",
        default=[],
        metavar="NAME",
        help="resolve a hostname through an exit relay (repeatable)",
    )
    parser.add_argument(
        "--socks-port",
        type=int,
        default=None,
        metavar="PORT",
        help="serve SOCKS5 on this port instead of making a request (0 picks one)",
    )
    parser.add_argument(
        "--socks-host",
        default="127.0.0.1",
        metavar="HOST",
        help="address to bind the SOCKS5 listener to (default: 127.0.0.1)",
    )
    parser.add_argument(
        "-X",
        "--method",
        default=None,
        help="HTTP method, e.g. GET, POST, PUT, PATCH, DELETE, HEAD (default: GET)",
    )
    parser.add_argument(
        "-d",
        "--data",
        default=None,
        metavar="DATA|@FILE|-",
        help="raw request body, or the bytes sent in --tcp mode; @FILE reads a file, - reads stdin",
    )
    parser.add_argument(
        "--json",
        default=None,
        metavar="JSON|@FILE|-",
        help="JSON request body sent as application/json",
    )
    parser.add_argument(
        "-F",
        "--form",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="form field (repeatable); becomes multipart when --file is given",
    )
    parser.add_argument(
        "--file",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="file upload field (repeatable, multipart/form-data)",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="NAME: VALUE",
        help="extra request header (repeatable)",
    )
    parser.add_argument(
        "-L",
        "--follow-redirects",
        action="store_true",
        help="follow 3xx Location headers",
    )
    parser.add_argument(
        "--allow-clearnet",
        action="store_true",
        help="allow non-.onion destinations",
    )
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--max-redirects", type=int, default=5)
    parser.add_argument("--cache", default=None, help="consensus cache path")
    parser.add_argument("--client-auth-key", default=None)
    parser.add_argument(
        "--isolation",
        default=None,
        metavar="KEY",
        help="circuit isolation key; matching keys share a circuit, '' forces a fresh one",
    )
    parser.add_argument(
        "--no-reuse",
        action="store_true",
        help="build a fresh circuit and stream for every request",
    )
    parser.add_argument(
        "--exit-attempts",
        type=int,
        default=3,
        metavar="N",
        help="try up to N exits when a stream is refused or times out (default: 3)",
    )
    parser.add_argument(
        "--padding",
        action="store_true",
        help="send VPADDING cells while idle to blur circuit timing",
    )
    parser.add_argument(
        "--bridge",
        action="append",
        default=[],
        metavar="LINE",
        help="use a bridge (repeatable): 'Bridge snowflake ADDR:PORT FP url=...' or a plain bridge",
    )
    parser.add_argument(
        "--bridges",
        default=None,
        metavar="FILE",
        help="read bridge lines from a bridges.txt-style file",
    )
    parser.add_argument(
        "--discover-webtunnel",
        action="store_true",
        help="fetch a current WebTunnel bridge when no --bridge/--bridges is given",
    )
    parser.add_argument(
        "--bridge-source",
        choices=BRIDGE_SOURCES,
        default="auto",
        help="bridge discovery source: auto (Moat then BridgeDB), moat, or bridgedb",
    )
    parser.add_argument(
        "--discovery-timeout",
        type=float,
        default=15.0,
        metavar="SECONDS",
        help="timeout for WebTunnel bridge discovery (default: 15)",
    )
    parser.add_argument(
        "--snowflake",
        action="store_true",
        help="use Tor's public Snowflake bridge through the embedded WebRTC transport",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print per-phase timings and circuit-pool statistics",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="stream the GET body to a file (incrementally, no buffering)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="continue an interrupted --output download with a Range request",
    )
    parser.add_argument("-i", "--include", action="store_true", help="print response headers")
    args = parser.parse_args(argv)

    if args.resolve and (args.url or args.tcp or args.socks_port is not None):
        parser.error("--resolve cannot be combined with a URL, --tcp or --socks-port")
    if args.tcp and (args.url or args.socks_port is not None):
        parser.error("--tcp cannot be combined with a URL or --socks-port")
    if args.socks_port is not None and args.url:
        parser.error("--socks-port cannot be combined with a positional URL")
    if args.socks_port is not None and not 0 <= args.socks_port <= 65535:
        parser.error("--socks-port must be between 0 and 65535")
    if not args.resolve and not args.tcp and not args.url and args.socks_port is None:
        parser.error("a URL is required unless --tcp, --resolve or --socks-port is used")

    if args.resolve:
        _reject_mode_flags(parser, args, allowed=())
        return _run_resolve(parser, args)
    if args.tcp:
        _reject_mode_flags(parser, args, allowed=("data",))
        return _run_tcp(parser, args)
    if args.socks_port is not None:
        _reject_mode_flags(parser, args, allowed=())
        return _run_socks(parser, args)

    method = (args.method or "GET").upper()
    if args.resume and method != "GET":
        parser.error("--resume only applies to GET downloads")
    if args.json is not None and (args.data is not None or args.form or args.file):
        parser.error("--json cannot be combined with --data, --form, or --file")
    if args.data is not None and (args.form or args.file):
        parser.error("--data cannot be combined with --form or --file")

    body: dict = {}
    try:
        headers = _parse_headers(args.header)
        if args.json is not None:
            raw = _read_source(args.json, "--json")
            try:
                body["json"] = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                parser.error(f"--json is not valid JSON: {exc}")
        elif args.data is not None:
            body["data"] = _read_source(args.data, "--data")
        else:
            if args.form:
                body["data"] = _parse_pairs(args.form, "--form")
            if args.file:
                body["files"] = _parse_uploads(args.file)
    except ValueError as exc:
        parser.error(str(exc))

    if args.resume and not args.output:
        parser.error("--resume requires --output")

    client = _make_client(parser, args)
    stream_to_file = args.output is not None and method == "GET"
    downloaded: dict | None = None
    try:
        if stream_to_file:
            downloaded = client.download(
                args.url,
                args.output,
                resume=args.resume,
                headers=headers or None,
                follow_redirects=args.follow_redirects,
                allow_clearnet=args.allow_clearnet,
                timeout=args.timeout,
                max_bytes=args.max_bytes,
                max_redirects=args.max_redirects,
                client_auth_key=args.client_auth_key,
                isolation_key=args.isolation,
                progress=_download_progress(args),
            )
        else:
            response = client.request_body(
                method,
                args.url,
                **body,
                headers=headers or None,
                follow_redirects=args.follow_redirects,
                allow_clearnet=args.allow_clearnet,
                timeout=args.timeout,
                max_bytes=args.max_bytes,
                max_redirects=args.max_redirects,
                client_auth_key=args.client_auth_key,
                isolation_key=args.isolation,
            )
    except KeyboardInterrupt:
        client.close()
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI reports the concrete failure
        print(f"torv3: {exc}", file=sys.stderr)
        _report_timings(client, args)
        client.close()
        return 1

    if downloaded is not None:
        print(
            f"\nHTTP {downloaded['status']} {downloaded['url']} "
            f"({downloaded['bytes']} bytes)",
            file=sys.stderr,
        )
        _report_timings(client, args)
        client.close()
        return 0

    payload = response["body"]
    _write_output(payload, args.output)
    print(
        f"\nHTTP {response['status']} {response['url']} ({len(payload)} bytes)",
        file=sys.stderr,
    )
    if args.include:
        for name, values in response["headers"].items():
            for value in values:
                print(f"{name}: {value}", file=sys.stderr)
    _report_timings(client, args)
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
