#!/bin/sh
# unit.sh — tests of csrc/ktls.c's static functions, which the kama tests cannot reach: tools/unit/*_test.c, each a program
# of its own that #includes ktls.c. Built without kama by tools/build-c.sh, with the package's own configuration, under
# AddressSanitizer and UndefinedBehaviorSanitizer. Arguments name cases; with none, every case runs. It needs clang and
# python3, and runs on macOS and Linux. CI's limbo job runs it. Not part of tools/test.sh, which a Windows machine without
# clang runs too.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin="$ROOT/out/unit/$(uname -s)-$(uname -m)/buffer_test"
"$ROOT/tools/build-c.sh" --flavor unit --config "$ROOT/csrc/ktls_crypto_user_config.h" \
    --cflags "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
    --ldflags "-fsanitize=address,undefined" -o "$bin" "$ROOT/tools/unit/buffer_test.c"
UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}; export UBSAN_OPTIONS
"$bin" "$@"
echo "unit.sh: OK"
