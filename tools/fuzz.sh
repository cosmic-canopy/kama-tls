#!/bin/sh
# fuzz.sh — libFuzzer harnesses on this package's C (tools/fuzz/), with AddressSanitizer, UndefinedBehaviorSanitizer
# and LeakSanitizer. Linux only, since Apple's clang has no libFuzzer: on the Mac, run it in kama-dev:
#
#   podman run --rm -v "$PWD":/w -w /w localhost/kama-dev tools/fuzz.sh <command>
#
#   build                    the four targets and the seed recorder, into out/fuzz/bin/
#   seeds                    record the corpus into out/fuzz/corpus/ and check every stream seed replays to the end
#   smoke                    each target over its corpus once: a quick check after a change to csrc/
#   run TARGET [SECONDS]     fuzz one target (default 600 s), on FUZZ_JOBS processes (default: every CPU)
#   repro TARGET FILE...     run a target on saved inputs, such as a crash from out/fuzz/artifacts/
#   coverage                 which functions of csrc/ktls.c the corpus and every run's finds reach (gcc and gcov)
#
# Targets: fuzz_server, fuzz_client, fuzz_cert, fuzz_load. The build's random generator and clock are the harness's
# (tools/fuzz/ktls_fuzz_crypto_config.h), so a run is reproducible; that configuration never ships. The corpus is
# generated from out/test-certs (tools/gen-certs.sh), so it is never tracked: it is stamped with ca.crt's hash, and
# a run against a stale one is refused. New inputs a run finds go to out/fuzz/work/, crashes to out/fuzz/artifacts/.
# An input that found a defect is committed to tools/fuzz/regress/<target>/, which smoke runs, unless it holds any of
# the generated PKI.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGETS="fuzz_server fuzz_client fuzz_cert fuzz_load"
OUT="$ROOT/out/fuzz"
BIN="$OUT/bin"
CC=${CC:-clang}; export CC

if [ "$(uname -s)" != Linux ]; then
    echo "fuzz.sh: libFuzzer needs Linux. On the Mac:" >&2
    echo "  podman run --rm -v \"\$PWD\":/w -w /w localhost/kama-dev tools/fuzz.sh ${*:-build}" >&2
    exit 2
fi

KTLS_FUZZ_CERTS="$ROOT/out/test-certs"; export KTLS_FUZZ_CERTS
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1}
# Only `nonnull-attribute` is recoverable in this build (see build), so halt_on_error stops a run at any report the
# suppressions do not name. Stack traces need a symbolizer: llvm-symbolizer, or binutils' addr2line where it is absent.
UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1:suppressions=$ROOT/tools/fuzz/ubsan.supp}
if ! command -v llvm-symbolizer >/dev/null 2>&1 && command -v addr2line >/dev/null 2>&1; then
    ASAN_OPTIONS="$ASAN_OPTIONS:external_symbolizer_path=$(command -v addr2line)"
    UBSAN_OPTIONS="$UBSAN_OPTIONS:external_symbolizer_path=$(command -v addr2line)"
fi
# libFuzzer's fork driver leaks in its own process (tools/fuzz/lsan.supp says which); the targets' leaks still count.
LSAN_OPTIONS=${LSAN_OPTIONS:-suppressions=$ROOT/tools/fuzz/lsan.supp}
export ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS

stamp() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$KTLS_FUZZ_CERTS/ca.crt"; }

target_ok() {
    case " $TARGETS " in *" $1 "*) ;; *) echo "fuzz.sh: no target '$1' (one of: $TARGETS)" >&2; exit 2 ;; esac
}

build() {
    probe=$(mktemp -d)
    printf 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }\n' > "$probe/p.c"
    if ! "$CC" -fsanitize=fuzzer "$probe/p.c" -o "$probe/p" 2>/dev/null; then
        rm -rf "$probe"
        echo "fuzz.sh: $CC cannot link -fsanitize=fuzzer (libFuzzer is missing)" >&2
        exit 2
    fi
    rm -rf "$probe"
    # Every UBSan check aborts, except `nonnull-attribute`, which tools/fuzz/ubsan.supp can excuse in one function.
    cflags="-g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"
    cflags="$cflags -fsanitize-recover=nonnull-attribute"
    for t in $TARGETS; do
        "$ROOT/tools/build-c.sh" --flavor fuzz --config "$ROOT/tools/fuzz/ktls_fuzz_crypto_config.h" --cflags "$cflags" \
            --ldflags "-fsanitize=fuzzer,address,undefined" --with-ktls -o "$BIN/$t" \
            "$ROOT/tools/fuzz/$t.c" "$ROOT/tools/fuzz/ktls_fuzz.c"
    done
    # The seed recorder has its own main; libFuzzer's runtime without its main supplies the coverage hooks the
    # instrumented objects call.
    nomain=$("$CC" -print-file-name="libclang_rt.fuzzer_no_main-$(uname -m).a")
    "$ROOT/tools/build-c.sh" --flavor fuzz --config "$ROOT/tools/fuzz/ktls_fuzz_crypto_config.h" --cflags "$cflags" \
        --ldflags "-fsanitize=address,undefined $nomain -lstdc++" --with-ktls -o "$BIN/seeds" \
        "$ROOT/tools/fuzz/seeds.c" "$ROOT/tools/fuzz/ktls_fuzz.c"
    echo "fuzz.sh: built $TARGETS seeds in $BIN"
}

need_corpus() {
    [ -x "$BIN/fuzz_server" ] || build
    if [ "$(cat "$OUT/corpus/STAMP" 2>/dev/null || true)" != "$(stamp)" ]; then
        echo "fuzz.sh: the corpus is missing or was recorded for other certificates; recording it" >&2
        seeds
    fi
}

seeds() {
    [ -x "$BIN/seeds" ] || build
    "$ROOT/tools/gen-certs.sh"
    rm -rf "$OUT/corpus"
    "$BIN/seeds" "$OUT/corpus"
    # A recorded stream must replay to the end of its handshake: if a change makes the harness's randomness or clock
    # differ from the recording, the corpus would quietly stop reaching past the first message.
    for t in fuzz_server fuzz_client; do
        if ! KTLS_FUZZ_REPLAY_CHECK=1 "$BIN/$t" "$OUT/corpus/$t"/* > "$OUT/replay-$t.log" 2>&1; then
            cat "$OUT/replay-$t.log" >&2
            echo "fuzz.sh: a $t seed does not replay to the end of its handshake" >&2
            exit 1
        fi
        echo "fuzz.sh: $t: $(grep -c '^Executed' "$OUT/replay-$t.log") seeds replay to the end"
    done
    stamp > "$OUT/corpus/STAMP"
    echo "fuzz.sh: corpus recorded; every stream seed replays"
}

# Each target over its corpus and over tools/fuzz/regress/<target>/, the committed inputs that once found a defect.
smoke() {
    need_corpus
    for t in $TARGETS; do
        "$BIN/$t" -runs=0 "$OUT/corpus/$t" 2>&1 | grep -E "INITED|DONE|ERROR|SUMMARY" || true
        set -- "$OUT/corpus/$t"/*
        [ -d "$ROOT/tools/fuzz/regress/$t" ] && set -- "$@" "$ROOT/tools/fuzz/regress/$t"/*
        if ! "$BIN/$t" "$@" > "$OUT/smoke-$t.log" 2>&1; then
            cat "$OUT/smoke-$t.log" >&2
            echo "fuzz.sh: $t failed on its corpus or its regression inputs" >&2
            exit 1
        fi
    done
    echo "fuzz.sh: smoke OK"
}

run() {
    t=$1 secs=${2:-600}
    target_ok "$t"
    need_corpus
    jobs=${FUZZ_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
    mkdir -p "$OUT/work/$t" "$OUT/artifacts/$t"
    fork=
    [ "$jobs" -gt 1 ] && fork="-fork=$jobs -ignore_timeouts=1 -ignore_ooms=1"
    # shellcheck disable=SC2086 # $fork is a list of flags, or nothing
    "$BIN/$t" $fork -max_total_time="$secs" -timeout=10 -rss_limit_mb=4096 -max_len=32768 -print_final_stats=1 \
        -artifact_prefix="$OUT/artifacts/$t/" "$OUT/work/$t" "$OUT/corpus/$t"
}

# A gcc build with --coverage of every target, each run through tools/fuzz/replay.c over its corpus and what runs
# found, and gcov's account of csrc/ktls.c: the functions no input reached, and the lines reached overall.
coverage() {
    need_corpus
    flavor_dir="$ROOT/out/c/$(uname -s)-$(uname -m)-cov"
    for t in $TARGETS; do
        CC=gcc "$ROOT/tools/build-c.sh" --flavor cov --config "$ROOT/tools/fuzz/ktls_fuzz_crypto_config.h" \
            --cflags "-O0 -g --coverage" --ldflags "--coverage" --with-ktls -o "$BIN/cov-$t" \
            "$ROOT/tools/fuzz/$t.c" "$ROOT/tools/fuzz/ktls_fuzz.c" "$ROOT/tools/fuzz/replay.c"
    done
    rm -f "$flavor_dir"/*.gcda
    for t in $TARGETS; do
        mkdir -p "$OUT/work/$t"
        "$BIN/cov-$t" "$OUT/corpus/$t" "$OUT/work/$t"
    done
    (cd "$ROOT" && gcov -n -f -o "$flavor_dir" csrc/ktls.c) > "$OUT/coverage.txt"
    python3 -I - "$OUT/coverage.txt" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
funcs = re.findall(r"Function '([^']+)'\nLines executed:([0-9.]+)% of (\d+)", text)
files = re.findall(r"File 'csrc/ktls.c'\nLines executed:([0-9.]+)% of (\d+)", text)
never = [f for f, pct, n in funcs if float(pct) == 0.0]
print("fuzz.sh: csrc/ktls.c: %s%% of %s lines; %d of %d functions reached" % (files[0][0], files[0][1], len(funcs) - len(never), len(funcs)))
print("fuzz.sh: never reached: " + (", ".join(sorted(never)) or "none"))
PY
}

repro() {
    t=$1
    shift
    target_ok "$t"
    [ -x "$BIN/$t" ] || build
    "$BIN/$t" "$@"
}

case "${1:-}" in
    build) build ;;
    seeds) seeds ;;
    smoke) smoke ;;
    run) [ $# -ge 2 ] || { echo "usage: fuzz.sh run TARGET [SECONDS]" >&2; exit 2; }; run "$2" "${3:-600}" ;;
    coverage) coverage ;;
    repro) [ $# -ge 3 ] || { echo "usage: fuzz.sh repro TARGET FILE..." >&2; exit 2; }; shift; repro "$@" ;;
    *) sed -n '2,19p' "$0" >&2; exit 2 ;;
esac
