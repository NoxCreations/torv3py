# Parser fuzzing

`fuzz_parsers.py` covers the network-facing parsers that consume untrusted
bytes:

- HTTP response headers and chunked bodies
- consensus documents and authority certificates
- microdescriptors and server/bridge descriptors
- onion descriptors, introduction points and link specifiers
- `RELAY_RESOLVED` DNS answers
- `consensus.json` and `.micro` cache loaders

## Local Atheris run

```bash
python -m pip install atheris
python fuzz/fuzz_parsers.py -max_total_time=60
```

The CI smoke check does not require Atheris:

```bash
python fuzz/fuzz_parsers.py --smoke
```

Malformed input is expected to raise a `TorError` (or a low-level
`ValueError`/`TypeError`/`zlib.error` while decoding). Any other exception or
hang is a fuzzing finding and should become a regression test in
`tests/test_parser_limits.py`.

## OSS-Fuzz

An OSS-Fuzz Python target can copy this module into `$OUT`:

```bash
cp fuzz/fuzz_parsers.py "$OUT/fuzz_parsers.py"
```

The harness never writes outside a private temporary directory and never
contacts the Tor network.
