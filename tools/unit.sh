#!/bin/sh
# unit.sh — tests of csrc/ktls.c's static functions, which the kama tests cannot reach: tools/unit/*_test.c, each a program
# of its own that #includes ktls.c. Built without kama by tools/build-c.sh, with the package's own configuration, under
# AddressSanitizer and UndefinedBehaviorSanitizer. buffer_test runs everywhere, and macos_roots_test on macOS. Arguments
# name cases of buffer_test; with none, every case of both runs. It needs clang and python3, and runs on macOS and Linux.
# CI's limbo job runs it, and so does the macOS one. Not part of tools/test.sh, which a Windows machine without clang runs
# too.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir="$ROOT/out/unit/$(uname -s)-$(uname -m)"
UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}; export UBSAN_OPTIONS
build() {
    "$ROOT/tools/build-c.sh" --flavor unit --config "$ROOT/csrc/ktls_crypto_user_config.h" \
        --cflags "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
        --ldflags "-fsanitize=address,undefined" -o "$dir/$1" "$ROOT/tools/unit/$1.c"
}
build buffer_test
"$dir/buffer_test" "$@"
if [ "$(uname -s)" = Darwin ] && [ $# -eq 0 ]; then
    build macos_roots_test
    "$dir/macos_roots_test"
fi
echo "unit.sh: OK"
