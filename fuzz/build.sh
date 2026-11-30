#!/bin/bash
# Minimal OSS-Fuzz Python build: the harness is self-contained.
set -euo pipefail
cp "$SRC/torv3py/fuzz/fuzz_parsers.py" "$OUT/fuzz_parsers.py"
