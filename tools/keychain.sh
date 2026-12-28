#!/bin/sh
# keychain.sh — what trustSystem() makes of roots that are really in macOS's Keychain. tests/src/macos_test.kama decides the
# rules on settings made in memory; this has macOS itself write the settings, and reads them back through the import
# (tools/keychain/keychain.c, under AddressSanitizer and UndefinedBehaviorSanitizer).
#
#   keychain.sh                  the parts that change nothing: an unknown CA, and a sandbox that hides the settings
#   keychain.sh --change-trust   also adds CAs to THIS MACHINE'S trusted roots and denies one of Apple's, and LEAVES THEM SO.
#                                It needs sudo and CI=true, and is for a machine that is thrown away: CI's macOS job runs it.
#
# Since macOS 11 a dialog asks for a password before a certificate's settings are changed or removed, even for root, and
# without a person it waits for ever. Only a certificate that has no settings yet gets its first ones without it. So every case
# has a certificate of its own, given settings once. Nothing holds the key of a CA made here, and it is valid for a day.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { echo "keychain.sh: macOS only" >&2; exit 2; }
change=0
case "${1:-}" in
    "") ;;
    --change-trust) change=1 ;;
    *) echo "usage: keychain.sh [--change-trust]" >&2; exit 2 ;;
esac
if [ "$change" -eq 1 ] && [ "${CI:-}" != true ]; then
    echo "keychain.sh: --change-trust leaves this machine trusting other roots, so it runs only where CI=true" >&2; exit 2
fi
OPENSSL=${OPENSSL:-openssl}
bin="$ROOT/out/keychain/keychain"
"$ROOT/tools/build-c.sh" --flavor unit --config "$ROOT/csrc/ktls_crypto_user_config.h" \
    --cflags "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
    --ldflags "-fsanitize=address,undefined" -o "$bin" "$ROOT/tools/keychain/keychain.c"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/ca.cnf" <<'CNF'
[req]
prompt = no
distinguished_name = dn
x509_extensions = ca
[dn]
CN = ${ENV::NAME}
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF

failed=0
fail() { echo "keychain.sh: FAIL: $*" >&2; failed=$((failed + 1)); }
der() { "$OPENSSL" x509 -in "$dir/$1.crt" -outform DER -out "$dir/$1.der"; }
# ca FILE: a CA of its own, whose key goes nowhere.
ca() {
    NAME="kama-tls keychain test: $1" "$OPENSSL" req -new -x509 -days 1 -nodes -newkey rsa:2048 -keyout /dev/null \
        -config "$dir/ca.cnf" -out "$dir/$1.crt" 2> "$dir/err" || { cat "$dir/err" >&2; exit 1; }
    der "$1"
}
# want WHAT EXPECTED COMMAND...
want() {
    what=$1 expected=$2; shift 2
    got=$("$@") || true
    if [ "$got" = "$expected" ]; then echo "keychain.sh: $what: $got"; else fail "$what: '$got', expected '$expected'"; fi
}
ca unknown
want "a CA the system does not know" "not trusted" "$bin" "$dir/unknown.der"
want "settings that cannot be read" "error -9" \
    sandbox-exec -p '(version 1)(allow default)(deny mach-lookup)' "$bin" "$dir/unknown.der"

if [ "$change" -eq 1 ]; then
    keychain=/Library/Keychains/System.keychain
    admin() { sudo perl -e 'alarm 20; exec @ARGV or exit 127' security "$@" < /dev/null; }
    # settings FILE NAME WHAT EXPECTED ARGUMENTS...: gives a certificate its administrator's settings. That macOS then lists it
    # is checked too, or a denial that never arrived would pass for one that works.
    settings() {
        file=$1 name=$2 what=$3 expected=$4; shift 4
        admin add-trusted-cert -d "$@" -k "$keychain" "$dir/$file.crt" ||
            { fail "$what: security add-trusted-cert failed or took 20 seconds (exit $?)"; return 0; }
        security dump-trust-settings -d > "$dir/dump" 2>&1 || true
        grep -qF "$name" "$dir/dump" || { fail "$what: macOS lists no settings for it"; cat "$dir/dump" >&2; return 0; }
        want "$what" "$expected" "$bin" "$dir/$file.der"
    }
    # new FILE WHAT EXPECTED ARGUMENTS...: the same, for a CA made here.
    new() { file=$1; shift; ca "$file"; settings "$file" "kama-tls keychain test: $file" "$@"; }

    new tls     "trusted for TLS by an administrator"        "trusted"     -r trustRoot -p ssl
    new all     "trusted for everything"                     "trusted"     -r trustRoot
    new mail    "trusted for mail alone"                     "not trusted" -r trustRoot -p smime
    new denied  "denied by an administrator"                 "not trusted" -r deny

    ca bare
    if admin add-certificates -k "$keychain" "$dir/bare.crt"; then
        security find-certificate -c "kama-tls keychain test: bare" "$keychain" > /dev/null || fail "macOS did not keep the bare CA"
        want "in the Keychain without trust settings" "not trusted" "$bin" "$dir/bare.der"
    else
        fail "security add-certificates failed or took 20 seconds"
    fi

    # One of Apple's own roots, which nothing on CI's machine needs. When macOS drops it, name another here.
    apple="Hongkong Post Root CA 3"
    security find-certificate -c "$apple" -p /System/Library/Keychains/SystemRootCertificates.keychain > "$dir/apple.crt" ||
        { echo "keychain.sh: macOS has no '$apple' any more: name another root" >&2; exit 1; }
    der apple
    want "one of Apple's roots" "trusted" "$bin" "$dir/apple.der"
    settings apple "$apple" "the same root, denied for TLS by an administrator" "not trusted" -r deny -p ssl
fi
[ "$failed" -eq 0 ] || { echo "keychain.sh: $failed failed" >&2; exit 1; }
echo "keychain.sh: OK"
