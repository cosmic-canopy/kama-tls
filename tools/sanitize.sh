#!/bin/sh
# sanitize.sh — build the package's tests under a sanitizer and run them once.
# - `thread`: ThreadSanitizer.
# - `address`: AddressSanitizer with UndefinedBehaviorSanitizer, and LeakSanitizer where the platform has it (Linux;
#   not macOS).
# `kama` is taken from $KAMA or the PATH, and must meet the tests' floor (tests/kama.json); `select` values carry
# build flags from 0.9.610 on. The build types live in a manifest written here, beside a copy of tests/src and
# tests/csrc, rather than in tests/kama.json; its `csources` must stay the same as that file's. A sanitizer exits
# non-zero after a report, and so does this script. Not part of the gate.
# `address` leaves out one check, -fsanitize=function. kama calls a contract's methods through function pointers cast to
# a `void *self` type (KAMA_GAPS.md KTLS-5), which that check reports in std before any of this package's code runs.
set -eu
case "${1:-}" in
    thread) type=TSAN ;;
    address) type=ASAN ;;
    *) echo "usage: sanitize.sh thread|address" >&2; exit 2 ;;
esac
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
KAMA=${KAMA:-kama}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

"$ROOT/tools/gen-certs.sh"
KTLS_TEST_CERTS="$ROOT/out/test-certs"; export KTLS_TEST_CERTS
cp -R "$ROOT/tests/src" "$tmp/src"
cp -R "$ROOT/tests/csrc" "$tmp/csrc"
cat > "$tmp/kama.json" <<EOF2
{
  "name": "tls_tests",
  "version": "0.1.0",
  "kind": "executable",
  "kama": ">=0.9.1073",
  "entry": "src/main.kama",
  "dependencies": { "@kama/tls": { "path": "$ROOT" } },
  "csources": [
    { "path": "csrc/windows_roots.c", "compileFor": ["OS_WINDOWS"] }, { "path": "csrc/macos_roots.c", "compileFor": ["OS_MACOS"] },
    "csrc/raw_client.c"
  ],
  "modules": { ".": { "visibility": "internal" } },
  "select": { "BUILD_TYPE": {
      "TSAN": { "inherits": "DEBUG",
                "cflags":  ["-fsanitize=thread", "-fno-omit-frame-pointer"],
                "ldflags": ["-fsanitize=thread"] },
      "ASAN": { "inherits": "DEBUG",
                "cflags":  ["-fsanitize=address,undefined", "-fno-sanitize=function", "-fno-sanitize-recover=all",
                             "-fno-omit-frame-pointer"],
                "ldflags": ["-fsanitize=address,undefined"] } } }
}
EOF2
UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}; export UBSAN_OPTIONS
"$KAMA" pkg install "$tmp/kama.json" >/dev/null
"$KAMA" build "$tmp/kama.json" --select BUILD_TYPE=$type -o "$tmp/tests-$1"
"$tmp/tests-$1"
echo "sanitize.sh $1: OK"
