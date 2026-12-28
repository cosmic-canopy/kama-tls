#!/bin/sh
# keychain.sh — what trustSystem() makes of a root that is really in macOS's Keychain. tests/src/macos_test.kama decides the
# rules on settings made in memory; this puts the test CA in the administrator's trust settings, and reads it back through
# the import (tools/keychain/keychain.c, under AddressSanitizer and UndefinedBehaviorSanitizer).
#
#   keychain.sh                  the parts that change nothing: an unknown CA, and a sandbox that hides the settings
#   keychain.sh --change-trust   also adds the test CA to THIS MACHINE'S trusted roots, denies it, and removes it. It needs
#                                sudo, and is for a machine that is thrown away: CI's macOS job runs it.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || { echo "keychain.sh: macOS only" >&2; exit 2; }
change=0
case "${1:-}" in
    "") ;;
    --change-trust) change=1 ;;
    *) echo "usage: keychain.sh [--change-trust]" >&2; exit 2 ;;
esac
"$ROOT/tools/gen-certs.sh"
crt="$ROOT/out/test-certs/ca.crt"
der="$ROOT/out/test-certs/ca.der"
bin="$ROOT/out/keychain/keychain"
"$ROOT/tools/build-c.sh" --flavor unit --config "$ROOT/csrc/ktls_crypto_user_config.h" \
    --cflags "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
    --ldflags "-fsanitize=address,undefined" -o "$bin" "$ROOT/tools/keychain/keychain.c"
want() {
    what=$1 expected=$2; shift 2
    got=$("$@")
    [ "$got" = "$expected" ] || { echo "keychain.sh: $what: '$got', expected '$expected'" >&2; exit 1; }
    echo "keychain.sh: $what: $got"
}
want "a CA the system does not know" "not trusted" "$bin" "$der"
want "settings that cannot be read" "error -9" sandbox-exec -p '(version 1)(allow default)(deny mach-lookup)' "$bin" "$der"
if [ "$change" -eq 1 ]; then
    # Root alone may not change the administrator's trust settings since macOS 11: a dialog asks for a password, and on a
    # machine without a person it waits for ever. So the right to is opened first, and put back at the end. macOS 15 refuses
    # that while System Integrity Protection is on, and CI's machines have it off. Every step has a time limit.
    keychain=/Library/Keychains/System.keychain
    right=com.apple.trust-settings.admin
    admin() { sudo perl -e 'alarm 30; exec @ARGV or exit 127' security "$@"; }
    must() { admin "$@" < /dev/null || { echo "keychain.sh: security $1 failed or took 30 seconds (exit $?)" >&2; exit 1; }; }
    rule=$(mktemp)
    security authorizationdb read "$right" > "$rule" 2>/dev/null
    [ -s "$rule" ] || { echo "keychain.sh: no rule for $right to put back" >&2; exit 1; }
    restore() {
        admin remove-trusted-cert -d "$crt" >/dev/null 2>&1 || true
        admin delete-certificate -c "kama-tls test CA" "$keychain" >/dev/null 2>&1 || true
        admin authorizationdb write "$right" < "$rule" >/dev/null 2>&1 || echo "keychain.sh: $right was not put back" >&2
        rm -f "$rule"
    }
    trap restore EXIT
    must authorizationdb write "$right" allow
    must add-trusted-cert -d -r trustRoot -p ssl -k "$keychain" "$crt"
    want "trusted for TLS by an administrator" "trusted" "$bin" "$der"
    must add-trusted-cert -d -r deny -p ssl -k "$keychain" "$crt"
    want "denied by an administrator" "not trusted" "$bin" "$der"
    must add-trusted-cert -d -r trustRoot -p smime -k "$keychain" "$crt"
    want "trusted for mail alone" "not trusted" "$bin" "$der"
    must add-trusted-cert -d -r trustRoot -k "$keychain" "$crt"
    want "trusted for everything" "trusted" "$bin" "$der"
    must remove-trusted-cert -d "$crt"
    want "in the Keychain without trust settings" "not trusted" "$bin" "$der"
fi
echo "keychain.sh: OK"
