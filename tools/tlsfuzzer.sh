#!/bin/sh
# tlsfuzzer.sh — run tlsfuzzer (https://github.com/tlsfuzzer/tlsfuzzer), a suite of scripts that send a server malformed and
# unusual handshakes and check its answers, against a server written with this package, and check the outcome of every case
# against tools/tlsfuzzer/expected.txt.
#
#   tools/tlsfuzzer.sh [--all] [--san] [--jobs N] [NAME ...]
#   tools/tlsfuzzer.sh --fetch
#
# - By default a script runs a seeded sample of 40 of its cases. --all runs all the cases of those scripts, about
#   56,000.
# - --san builds the server under AddressSanitizer and UndefinedBehaviorSanitizer, and LeakSanitizer's leaks do not count,
#   since the server is killed and never ends.
# - NAME picks scripts by the names in tools/tlsfuzzer/runs.txt, which says how each one is run, and which are not.
# - --fetch only fetches. After it the rest needs no network, and in a container is best given none.
# - The suite is pinned by commit and SHA-256 below, since tlsfuzzer has no releases, and so are the three pure Python
#   packages that it needs. They are fetched once into out/tlsfuzzer/. tlsfuzzer is GPLv2 and tlslite-ng LGPLv2, so nothing
#   of theirs is tracked here, and nothing here imports them: tools/tlsfuzzer/run.py runs the scripts as programs.
#   Moving a pin means re-reading every line of runs.txt and expected.txt.
# - The server is tools/tlsfuzzer/src/main.kama, a TlsStream over a TcpStream. tools/tlsfuzzer/compare.py prints a summary, and
#   exits non-zero when an outcome drifts from the baseline.
# `kama` is taken from $KAMA or the PATH. It needs python3 and curl, and runs on macOS and Linux. Not part of the gate.
set -eu
SUITE_COMMIT=51aad6e9ae42f5b045fa9b76129fe0746631784d
SUITE_SHA256=cf932e032b0adc92c77e6b1725cb2e3f95c931e6749d06c557d6758662a951d5
SUITE_URL="https://codeload.github.com/tlsfuzzer/tlsfuzzer/tar.gz/$SUITE_COMMIT"
FILES=https://files.pythonhosted.org/packages
# SHA-256 and URL of each package: tlslite-ng, and the two it needs.
PACKAGES="d69afaa207972506fcdad4362de09a422f0c8b780f370ec881cf7e789e858aa1 $FILES/c2/e5/c322c6b5fa51da8c55f1cbb4c154312ae9716f64440e9397facef1a680cd/tlslite_ng-0.9.0b2-py3-none-any.whl
30638e27cf77b7e15c4c4cc1973720149e1033827cfd00661ca5c8cc0cdb24c3 $FILES/cb/a3/460c57f094a4a165c84a1341c373b0a4f5ec6ac244b998d5021aade89b77/ecdsa-0.19.1-py2.py3-none-any.whl
4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 $FILES/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl"

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
KAMA=${KAMA:-kama}
here="$ROOT/tools/tlsfuzzer" out="$ROOT/out/tlsfuzzer"
san=0 fetch=0 all= jobs=
while [ $# -gt 0 ]; do
    case "$1" in
        --all) all=--all; shift ;;
        --san) san=1; shift ;;
        --fetch) fetch=1; shift ;;
        --jobs) jobs="--jobs $2"; shift 2 ;;
        --) shift; break ;;
        -*) echo "usage: tlsfuzzer.sh [--all] [--san] [--jobs N] [NAME ...] | --fetch" >&2; exit 2 ;;
        *) break ;;
    esac
done

# get SHA256 URL FILE: fetch URL into FILE, or stop when it is not the file that was pinned.
get() {
    echo "tlsfuzzer.sh: fetching $2" >&2
    curl -fsSL --proto '=https' -o "$3" "$2"
    got=$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$3")
    if [ "$got" != "$1" ]; then echo "tlsfuzzer.sh: sha256 mismatch for $2: got $got, want $1" >&2; exit 1; fi
}

# The directory's name holds every pin, so a moved one is fetched afresh. It appears under that name only when complete.
pins=$(printf '%s %s\n' "$SUITE_SHA256" "$PACKAGES" | python3 -I -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])')
suite="$out/suite-$pins"
if [ ! -d "$suite" ]; then
    mkdir -p "$out"
    dl=$(mktemp -d "$out/dl.XXXXXX"); trap 'rm -rf "$dl"' EXIT
    mkdir "$dl/new" "$dl/new/tlsfuzzer" "$dl/new/packages"
    get "$SUITE_SHA256" "$SUITE_URL" "$dl/suite.tar.gz"
    tar -xzf "$dl/suite.tar.gz" -C "$dl/new/tlsfuzzer" --strip-components=1
    echo "$PACKAGES" | while read -r sum url; do
        get "$sum" "$url" "$dl/package.whl"
        python3 -I -m zipfile -e "$dl/package.whl" "$dl/new/packages"
    done
    mv "$dl/new" "$suite"
fi
[ "$fetch" -eq 0 ] || { echo "tlsfuzzer.sh: fetched $suite"; exit 0; }

"$ROOT/tools/gen-certs.sh"
"$KAMA" pkg install "$here/kama.json" >/dev/null
peer="$out/bin/$(uname -s)-$(uname -m)/peer"; mkdir -p "$(dirname "$peer")"
if [ "$san" -eq 1 ]; then
    # tools/sanitize.sh says why this build type leaves out -fsanitize=function.
    peer="$peer-san"
    ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}; export ASAN_OPTIONS
    "$KAMA" build "$here/kama.json" --select BUILD_TYPE=ASAN -o "$peer"
else
    "$KAMA" build "$here/kama.json" --release -o "$peer"
fi
# shellcheck disable=SC2086 # $all and $jobs are options, or nothing
python3 -I "$here/run.py" --suite "$suite/tlsfuzzer" --packages "$suite/packages" --peer "$peer" --certs "$ROOT/out/test-certs" \
    --runs "$here/runs.txt" --out "$out/results.json" $all $jobs "$@"
python3 -I "$here/compare.py" --results "$out/results.json" --baseline "$here/expected.txt"
echo "tlsfuzzer.sh: OK"
