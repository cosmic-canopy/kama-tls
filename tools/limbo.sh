#!/bin/sh
# limbo.sh — run x509-limbo (https://github.com/C2SP/x509-limbo), the shared suite of X.509 path-validation testcases,
# against this package's certificate verification, and check the answers against tools/limbo/expected.txt.
#
#   tools/limbo.sh [--no-san] [-- harness options]
#
# - limbo.json is pinned by commit and SHA-256 below. x509-limbo publishes no releases, and limbo.json is committed at
#   the repository root, so a pin is a commit. It is fetched once into out/limbo/<sha256>/.
# - tools/limbo/limbo.c verifies each testcase as a ktls client verifies a server's chain (see its header). It is built
#   by tools/build-c.sh, with AddressSanitizer and UndefinedBehaviorSanitizer unless --no-san, so the suite's hostile
#   certificates exercise the parsers too.
# - tools/limbo/compare.py prints a summary per family and exits non-zero when the answers drift from the baseline.
#   Moving the pin means re-reading every line of the baseline.
# Needs a C compiler (CC, default clang), python3 and curl, and no kama. Runs on macOS and Linux. Not part of the gate.
set -eu
LIMBO_COMMIT=1080e565f26e544bbe9cf99953be8a57c08e7e20
LIMBO_SHA256=611e337b9fb477b927bae65434650692cb9d2070ff5b05f975d0403510acd4de
URL="https://raw.githubusercontent.com/C2SP/x509-limbo/$LIMBO_COMMIT/limbo.json"

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
san=1
if [ "${1:-}" = "--no-san" ]; then san=0; shift; fi
[ "${1:-}" = "--" ] && shift

sha256() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }

suite="$ROOT/out/limbo/$LIMBO_SHA256/limbo.json"
if [ ! -f "$suite" ] || [ "$(sha256 "$suite")" != "$LIMBO_SHA256" ]; then
    dl=$(mktemp -d "$ROOT/out/limbo.dl.XXXXXX" 2>/dev/null) || { mkdir -p "$ROOT/out"; dl=$(mktemp -d "$ROOT/out/limbo.dl.XXXXXX"); }
    trap 'rm -rf "$dl"' EXIT
    echo "limbo.sh: fetching $URL" >&2
    curl -fsSL --proto '=https' -o "$dl/limbo.json" "$URL"
    got=$(sha256 "$dl/limbo.json")
    if [ "$got" != "$LIMBO_SHA256" ]; then
        echo "limbo.sh: sha256 mismatch for limbo.json at $LIMBO_COMMIT: got $got, want $LIMBO_SHA256" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$suite")"
    mv "$dl/limbo.json" "$suite"
fi

if [ "$san" -eq 1 ]; then
    flavor=limbo
    cflags="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
    ldflags="-fsanitize=address,undefined"
else
    flavor=limbo-nosan cflags="-g -O2" ldflags=
fi
bin="$ROOT/out/limbo/bin/limbo-$flavor"
"$ROOT/tools/build-c.sh" --flavor "$flavor" --config "$ROOT/tools/limbo/ktls_limbo_crypto_config.h" \
    --cflags "$cflags" --ldflags "$ldflags" -o "$bin" "$ROOT/tools/limbo/limbo.c" "$ROOT/tools/limbo/limbo_json.c"

UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}; export UBSAN_OPTIONS
"$bin" "$@" < "$suite" > "$ROOT/out/limbo/results.json"
python3 -I "$ROOT/tools/limbo/compare.py" --limbo "$suite" --results "$ROOT/out/limbo/results.json" \
    --baseline "$ROOT/tools/limbo/expected.txt"
echo "limbo.sh: OK"
