#!/bin/sh
# build-c.sh — build a C program over this package's C, without the kama compiler. The audit's harnesses use it
# (tools/limbo.sh, tools/fuzz.sh).
#
#   build-c.sh --flavor NAME --config HEADER [--cflags "…"] [--ldflags "…"] [--with-ktls] -o OUT file.c…
#
# - The vendored Mbed TLS sources and the include path come from kama.json's `csources` and `cincludes`, and kama's
#   own rules are mirrored: -std=gnu11; csrc/ and every directory holding a `.c` file on the include path; the two
#   user-config flags. So a harness compiles the vendored tree the way a consumer's build does.
# - HEADER replaces csrc/ktls_crypto_user_config.h as TF_PSA_CRYPTO_USER_CONFIG_FILE. It #includes that file and
#   adds only the flavor's deltas, so the package's own configuration is what gets tested. The Mbed TLS user config
#   stays csrc/ktls_mbedtls_user_config.h.
# - The vendored objects are cached in out/c/<system>-<machine>-<flavor>/libvendored.a, keyed on a hash of the
#   compiler, the flags, the configs and the vendored tree. The platform is in the path because the Mac and the
#   kama-dev container share out/.
# - --with-ktls links csrc/ktls.c, compiled fresh each time. A harness that #includes ktls.c leaves it out.
# - CC defaults to clang. --cflags apply to every translation unit of the flavor, and --ldflags to the link alone.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-clang}
flavor= config= cflags= ldflags= with_ktls=0 out=
while [ $# -gt 0 ]; do
    case "$1" in
        --flavor) flavor=$2; shift 2 ;;
        --config) config=$2; shift 2 ;;
        --cflags) cflags=$2; shift 2 ;;
        --ldflags) ldflags=$2; shift 2 ;;
        --with-ktls) with_ktls=1; shift ;;
        -o) out=$2; shift 2 ;;
        --) shift; break ;;
        -*) echo "build-c.sh: unknown option $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
if [ -z "$flavor" ] || [ -z "$config" ] || [ -z "$out" ] || [ $# -eq 0 ]; then
    echo "usage: build-c.sh --flavor NAME --config HEADER [--cflags …] [--ldflags …] [--with-ktls] -o OUT file.c…" >&2
    exit 2
fi
[ -f "$config" ] || { echo "build-c.sh: no config header $config" >&2; exit 2; }
config_dir=$(CDPATH= cd -- "$(dirname -- "$config")" && pwd)
config_name=$(basename -- "$config")
dir="$ROOT/out/c/$(uname -s)-$(uname -m)-$flavor"
mkdir -p "$dir/obj"

# The vendored sources (all but csrc/ktls.c), the include directories and macOS's frameworks, from the manifest. An entry gated with
# `compileFor` is not part of a POSIX build, and the root manifest has none today.
python3 -I - "$ROOT/kama.json" > "$dir/manifest.txt" <<'EOF'
import json, os, sys
m = json.load(open(sys.argv[1]))
srcs = []
for e in m["csources"]:
    if isinstance(e, dict):
        if e.get("compileFor"):
            continue
        e = e["path"]
    srcs.append(e)
incs = ["csrc"] + m["cincludes"]
for s in srcs:
    d = os.path.dirname(s)
    if d not in incs:
        incs.append(d)
for i in incs:
    print("I " + i)
for s in srcs:
    if s != "csrc/ktls.c":
        print("S " + s)
for e in m.get("ldflags", []):
    if sys.platform == "darwin" and e.get("compileFor") == ["OS_MACOS"]:
        print("L " + e["flag"])
EOF
incs=$(sed -n 's/^I //p' "$dir/manifest.txt")
srcs=$(sed -n 's/^S //p' "$dir/manifest.txt")
libs=$(sed -n 's/^L //p' "$dir/manifest.txt")   # the frameworks ktls.c needs on macOS

# One compile command for every translation unit of the flavor, so the struct layouts and `mbedtls_time`'s form
# agree across them. Paths are relative to the repository root.
{
    echo '#!/bin/sh'
    echo "# Written by tools/build-c.sh for the flavor '$flavor'."
    echo "cd '$ROOT'"
    printf 'exec %s -std=gnu11 -pthread' "$CC"
    printf " '%s'" '-DMBEDTLS_USER_CONFIG_FILE="ktls_mbedtls_user_config.h"' \
        "-DTF_PSA_CRYPTO_USER_CONFIG_FILE=\"$config_name\"" "-I$config_dir"
    for i in $incs; do printf " '-I%s'" "$i"; done
    printf ' %s "$@"\n' "$cflags"
} > "$dir/cc.sh"
chmod +x "$dir/cc.sh"

# The cache key: the compiler, the compile command, the configs and the whole vendored tree.
key=$(python3 -I - "$ROOT" "$dir/cc.sh" "$config_dir/$config_name" "$("$CC" --version 2>&1 | head -1)" <<'EOF'
import hashlib, os, sys
root, cc, config, version = sys.argv[1:5]
h = hashlib.sha256(version.encode())
paths = [cc, config, os.path.join(root, "csrc/ktls_crypto_user_config.h"),
         os.path.join(root, "csrc/ktls_mbedtls_user_config.h")]
for dp, dns, fs in os.walk(os.path.join(root, "third_party/mbedtls")):
    dns.sort()
    paths += [os.path.join(dp, f) for f in sorted(fs)]
for p in paths:
    h.update(p.encode() + b"\0" + open(p, "rb").read())
print(h.hexdigest())
EOF
)
if [ "$(cat "$dir/stamp" 2>/dev/null || true)" != "$key" ]; then
    echo "build-c.sh: compiling the vendored sources for '$flavor'" >&2
    rm -f "$dir/stamp" "$dir/libvendored.a" "$dir"/obj/*.o
    jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
    pids= n=0 failed=0
    for src in $srcs; do
        "$dir/cc.sh" -c "$src" -o "$dir/obj/$(basename "$src" .c).o" &
        pids="$pids $!"; n=$((n + 1))
        if [ "$n" -ge "$jobs" ]; then
            for p in $pids; do wait "$p" || failed=1; done
            pids= n=0
        fi
    done
    for p in $pids; do wait "$p" || failed=1; done
    [ "$failed" -eq 0 ] || { echo "build-c.sh: a vendored source failed to compile" >&2; exit 1; }
    ar rcs "$dir/libvendored.a" "$dir"/obj/*.o
    echo "$key" > "$dir/stamp"
fi

objs=
if [ "$with_ktls" -eq 1 ]; then
    # Rebuilt when ktls.c, ktls.h or the vendored build is newer. So every program of a flavor links the one object,
    # and a coverage build's counts for it add up across them.
    if [ ! "$dir/ktls.o" -nt "$ROOT/csrc/ktls.c" ] || [ ! "$dir/ktls.o" -nt "$ROOT/csrc/ktls.h" ] ||
       [ ! "$dir/ktls.o" -nt "$dir/stamp" ]; then
        "$dir/cc.sh" -c csrc/ktls.c -o "$dir/ktls.o"
    fi
    objs="$dir/ktls.o"
fi
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
mkdir -p "$(dirname -- "$out")"
abs=
for f in "$@"; do
    case "$f" in /*) abs="$abs $f" ;; *) abs="$abs $PWD/$f" ;; esac
done
# shellcheck disable=SC2086 # the lists are space-separated paths without spaces, and the flags are meant to split
"$dir/cc.sh" $abs $objs "$dir/libvendored.a" $ldflags $libs -o "$out"
