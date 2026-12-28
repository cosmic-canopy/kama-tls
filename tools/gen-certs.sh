#!/bin/sh
# gen-certs.sh — the throwaway PKI the tests handshake with, generated into out/test-certs.
#
# Nothing here is ever tracked. out/ is gitignored, so no key can reach a commit or a published tarball
# (`kama publish` refuses secret-shaped names, and the registry refuses them again). The files are
# regenerated whenever the directory is missing; `--force` regenerates them anyway.
#
#   ca.crt                       the CA every good certificate chains to
#   ca.der                       ca.crt as DER, for the Windows store tests, which add a certificate by its encoding
#   other-ca.crt                 a CA nothing chains to: verification against it must fail
#   eku-ca.crt / eku-ca.der      a CA whose extendedKeyUsage is codeSigning alone: Windows must not trust it for TLS
#   server.crt / server.key      RSA-2048, CN=localhost, SAN localhost / 127.0.0.1 / ::1
#   server-ec.crt / .key         ECDSA P-256, the same names
#   server-ec-pkcs8.key          server-ec.key as PKCS#8, the form OpenSSL 3 writes a new key in
#   wronghost.crt / .key         RSA, CN and SAN wrong.example: a hostname check must fail
#   cn-ip.crt / .key             RSA, CN=127.0.0.1 and no SAN at all: an IP address is named only by an IP SAN
#   sni-other.crt / .key         RSA, SAN other.test: a second identity a server chooses by SNI
#   sni-wild.crt / .key          RSA, SAN *.wild.test: chosen for one label under wild.test
#   sni-exact.crt / .key         RSA, SAN a.wild.test: an exact name, chosen over the wildcard
#   sni-cn.crt / .key            RSA, CN=cn-only.test and no SAN: a name only the common name carries
#   ip-san.crt / .key            RSA, CN=ip-san.test and SAN 127.0.0.1 alone: its CN names nothing, since it has a SAN
#   wild-tld.crt / .key          RSA, SAN *.test: a wildcard directly under a top-level name, which covers nothing
#   underscore.crt / .key        RSA, SAN foo_bar.wild.test: a name outside RFC 1123, which DNS allows
#   expired.crt / .key           RSA, localhost, valid 2020-01-01 to 2021-01-01: must fail as expired
#   future.crt / .key            RSA, localhost, valid from 2090: must fail as not yet valid
#   client-usage.crt / .key      RSA, CN=tls-client, whose keyUsage is keyAgreement alone: it may not sign a handshake
#   client.crt / client.key      RSA, CN=tls-client, clientAuth: for servers that require a client cert
#   client-ec256 / -ec384 / -ec521 .crt/.key   ECDSA client certificates like client.crt, for tools/tlsfuzzer.sh
#   client-pkcs8.key             client.key encrypted as PKCS#8 (PBES2, AES-256-CBC, HMAC-SHA256)
#   client-trad.key              client.key encrypted as a traditional PEM (AES-256-CBC); both use KEY_PASSWORD
#   mismatch.key                 an RSA key that is NOT client.crt's: an identity check must fail
#   client.der / client-key.der  client.crt and client.key as DER (the key as PKCS#8)
#   server-sha224 / -sha384 / -sha1 .crt/.key   localhost leaves signed with that hash, each with a .endpoint file:
#                                the RFC 5929 tls-server-end-point hash in hex, computed by openssl from the DER
#   revoked.crt / revoked.key    a localhost leaf the CA has revoked
#   revoked.crl                  the CA's CRL, listing revoked.crt; crldir/<hash>.r0 is the same CRL, named as
#                                OpenSSL's hashed-directory lookup names it
#   empty.crl                    the CA's CRL before the revocation: lists nothing
#   other-ca.crl                 an empty CRL from the untrusted CA, so a CRL set can lack the trusted CA's
#   expired.crl, future.crl, sha1.crl   CRLs of the CA's whose nextUpdate is past, whose lastUpdate is 2090, signed with SHA-1
#   forged.crl                   a CRL in the CA's name, signed with another key
#   small-ca.crt                 a CA with an RSA-1024 key; small.crt / .key is its localhost leaf
#   ica-*.crt                    intermediate CAs under ca.crt, each with limits on what it may issue:
#     ica-plain                    none
#     ica-tls                      extendedKeyUsage serverAuth and clientAuth
#     ica-server                   extendedKeyUsage serverAuth
#     ica-any                      extendedKeyUsage anyExtendedKeyUsage
#     ica-email                    extendedKeyUsage emailProtection
#     ica-nc                       nameConstraints, not critical, that exclude localhost
#     ica-nc-critical              the same, marked critical
#     ica-under-email              none of its own, but issued by ica-email
#   via-ica-*-server / -client   a localhost server leaf and a client leaf from each, followed by the CAs above it
#   ünïcode/                     ca.crt, client.crt, client.key and revoked.crl again, in a directory whose name is not
#                                ASCII: a file loader must open a UTF-8 path on every platform
#
# Every leaf is signed with `openssl ca`, which takes explicit validity dates on every OpenSSL 3 (the newer
# `x509 -not_before` is 3.4+ only). OPENSSL picks the binary (default `openssl`). It must be OpenSSL, not the
# LibreSSL macOS ships as /usr/bin/openssl: LibreSSL cannot choose PBES2's PRF, and its default is HMAC-SHA1,
# so client-pkcs8.key would quietly test something else. On macOS: OPENSSL=$(brew --prefix openssl@3)/bin/openssl.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIR="$ROOT/out/test-certs"
OPENSSL=${OPENSSL:-openssl}

# Bump GENERATION when the set of files changes, so an older out/test-certs is regenerated rather than used.
GENERATION=13
KEY_PASSWORD='kama-tls test key pw'
if [ "$(cat "$DIR/.generation" 2>/dev/null)" = "$GENERATION" ] && [ "${1:-}" != "--force" ]; then
    exit 0
fi
case "$("$OPENSSL" version 2>/dev/null)" in
    OpenSSL\ [3-9]*) ;;
    *) echo "gen-certs: $OPENSSL is $("$OPENSSL" version 2>/dev/null || echo "not runnable"); OpenSSL 3 or later is needed (set OPENSSL)" >&2; exit 1 ;;
esac
rm -rf "$DIR"
mkdir -p "$DIR/work"
cd "$DIR/work"

ossl() { "$OPENSSL" "$@" >/dev/null 2>"err.txt" || { echo "gen-certs: $OPENSSL $1 failed:" >&2; cat err.txt >&2; exit 1; }; }

cat > ca.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = kama-tls test CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ca]
default_ca = test
[test]
dir = .
database = index.txt
serial = serial
new_certs_dir = .
certificate = ca.crt
private_key = ca.key
default_md = sha256
policy = anything
copy_extensions = none
unique_subject = no
[anything]
commonName = supplied
[server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1, IP:::1
[wronghost]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:wrong.example
[sni_other]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.test
[sni_wild]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.wild.test
[sni_exact]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:a.wild.test
[ip_san]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
[wild_tld]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.test
[underscore]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:foo_bar.wild.test
[client_usage]
basicConstraints = CA:FALSE
keyUsage = critical, keyAgreement
extendedKeyUsage = clientAuth
[nosan]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
[client]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
[v3_eku_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
EOF
sed 's/kama-tls test CA/kama-tls UNTRUSTED CA/' ca.cnf > other-ca.cnf
sed 's/kama-tls test CA/kama-tls CODE-SIGNING CA/' ca.cnf > eku-ca.cnf
touch index.txt
echo 1000 > serial

ossl req -new -x509 -days 3650 -nodes -newkey rsa:2048 -keyout ca.key -out ca.crt -config ca.cnf -extensions v3_ca
ossl req -new -x509 -days 3650 -nodes -newkey rsa:2048 -keyout other-ca.key -out other-ca.crt -config other-ca.cnf -extensions v3_ca
ossl req -new -x509 -days 3650 -nodes -newkey rsa:2048 -keyout eku-ca.key -out eku-ca.crt -config eku-ca.cnf -extensions v3_eku_ca
ossl x509 -in ca.crt -outform DER -out ../ca.der
ossl x509 -in eku-ca.crt -outform DER -out ../eku-ca.der

# leaf <name> <CN> <extensions section> <key: rsa|ec|ec384|ec521> [startdate enddate]
leaf() {
    case "$4" in
        ec) ossl ecparam -name prime256v1 -genkey -noout -out "$1.key" ;;
        ec384) ossl ecparam -name secp384r1 -genkey -noout -out "$1.key" ;;
        ec521) ossl ecparam -name secp521r1 -genkey -noout -out "$1.key" ;;
        *) ossl genrsa -out "$1.key" 2048 ;;
    esac
    printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = %s\n' "$2" > "$1.cnf"
    ossl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
    if [ $# -ge 6 ]; then
        ossl ca -batch -config ca.cnf -extfile ca.cnf -extensions "$3" -startdate "$5" -enddate "$6" -in "$1.csr" -out "$1.crt"
    else
        ossl ca -batch -config ca.cnf -extfile ca.cnf -extensions "$3" -days 825 -md "${MD:-sha256}" -in "$1.csr" -out "$1.crt"
    fi
    # `openssl ca` writes a text dump before the PEM block; keep only the certificate.
    sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$1.crt" > "../$1.crt"
    cp "$1.key" "../$1.key"
}

leaf server     localhost     server    rsa
leaf server-ec  localhost     server    ec
leaf wronghost  wrong.example wronghost rsa
leaf cn-ip      127.0.0.1     nosan     rsa
leaf sni-other  other.test    sni_other rsa
leaf sni-wild   '*.wild.test' sni_wild  rsa
leaf sni-exact  a.wild.test   sni_exact rsa
leaf sni-cn     cn-only.test  nosan     rsa
leaf ip-san     ip-san.test   ip_san    rsa
leaf wild-tld   wild-tld      wild_tld  rsa
leaf underscore underscore    underscore rsa
leaf expired    localhost     server    rsa 20200101000000Z 20210101000000Z
leaf future     localhost     server    rsa 20900101000000Z 20910101000000Z
leaf client-usage tls-client  client_usage rsa
leaf client     tls-client    client    rsa
leaf client-ec256 tls-client  client    ec
leaf client-ec384 tls-client  client    ec384
leaf client-ec521 tls-client  client    ec521

# Leaves signed with other hashes, and the end-point hash RFC 5929 assigns each: SHA-1 (like MD5) becomes SHA-256,
# every other hash is used as it is.
# (MD is set and cleared around the call: an assignment in front of a shell function call outlives it in sh.)
for md in sha224 sha384 sha1; do
    MD=$md; leaf "server-$md" localhost server rsa; MD=
    case $md in sha1) dg=sha256 ;; *) dg=$md ;; esac
    "$OPENSSL" x509 -in "../server-$md.crt" -outform DER | "$OPENSSL" dgst "-$dg" -binary | od -An -v -tx1 | tr -d ' \n' > "../server-$md.endpoint"
done

# The client key, encrypted both ways Mbed TLS reads (it has no DES), and a key that pairs with nothing.
ossl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -in client.key -out ../client-pkcs8.key -passout "pass:$KEY_PASSWORD"
if ! "$OPENSSL" rsa -aes256 -traditional -in client.key -out ../client-trad.key -passout "pass:$KEY_PASSWORD" 2>/dev/null; then
    ossl rsa -aes256 -in client.key -out ../client-trad.key -passout "pass:$KEY_PASSWORD"   # LibreSSL: traditional already
fi
grep -q 'Proc-Type: 4,ENCRYPTED' ../client-trad.key || { echo "gen-certs: client-trad.key is not a traditional encrypted PEM" >&2; exit 1; }
ossl pkcs8 -topk8 -nocrypt -in server-ec.key -out ../server-ec-pkcs8.key
ossl genrsa -out ../mismatch.key 2048
ossl x509 -in client.crt -outform DER -out ../client.der
ossl pkcs8 -topk8 -nocrypt -in client.key -outform DER -out ../client-key.der

# Revocation: an empty CRL first, then revoke a leaf and issue the CRL that lists it. The untrusted CA issues an
# empty CRL of its own.
ossl ca -batch -config ca.cnf -gencrl -crldays 3650 -out ../empty.crl
leaf revoked localhost server rsa
ossl ca -batch -config ca.cnf -revoke revoked.crt
ossl ca -batch -config ca.cnf -gencrl -crldays 3650 -out ../revoked.crl
mkdir -p ../crldir
cp ../revoked.crl "../crldir/$("$OPENSSL" crl -hash -noout -in ../revoked.crl).r0"
sed -e 's/^database = index.txt/database = other-index.txt/' -e 's/^certificate = ca.crt/certificate = other-ca.crt/' \
    -e 's/^private_key = ca.key/private_key = other-ca.key/' ca.cnf > other-ca-sign.cnf
touch other-index.txt
ossl ca -batch -config other-ca-sign.cnf -gencrl -crldays 3650 -out ../other-ca.crl

# CRLs that must not be believed.
ossl ca -batch -config ca.cnf -gencrl -crl_lastupdate 20200101000000Z -crl_nextupdate 20210101000000Z -out ../expired.crl
ossl ca -batch -config ca.cnf -gencrl -crl_lastupdate 20900101000000Z -crl_nextupdate 20910101000000Z -out ../future.crl
ossl ca -batch -config ca.cnf -gencrl -crldays 3650 -md sha1 -out ../sha1.crl
# The same name as ca.crt and another key.
ossl req -new -x509 -days 3650 -nodes -newkey rsa:2048 -keyout forged-ca.key -out forged-ca.crt -config ca.cnf -extensions v3_ca
sed -e 's/^database = index.txt/database = forged-index.txt/' -e 's/^certificate = ca.crt/certificate = forged-ca.crt/' \
    -e 's/^private_key = ca.key/private_key = forged-ca.key/' ca.cnf > forged-ca-sign.cnf
touch forged-index.txt
ossl ca -batch -config forged-ca-sign.cnf -gencrl -crldays 3650 -out ../forged.crl
sed 's/kama-tls test CA/kama-tls SMALL CA/' ca.cnf > small-ca.cnf
ossl req -new -x509 -days 3650 -nodes -newkey rsa:1024 -keyout small-ca.key -out small-ca.crt -config small-ca.cnf -extensions v3_ca
ossl x509 -req -in server.csr -CA small-ca.crt -CAkey small-ca.key -set_serial 0x4001 -days 825 -sha256 -extfile ca.cnf \
    -extensions server -out ../small.crt
cp server.key ../small.key

# ica <name> <extendedKeyUsage or -> <nameConstraints or -> [issuer]: an intermediate CA, and a leaf of each kind from it.
ica() {
    issuer=${4:-ca}
    { printf '[v3]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n'
      [ "$2" = - ] || printf 'extendedKeyUsage = %s\n' "$2"
      [ "$3" = - ] || printf 'nameConstraints = %s\n' "$3"; } > "$1.ext"
    printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = kama-tls %s\n' "$1" > "$1.cnf"
    ossl ecparam -name prime256v1 -genkey -noout -out "$1.key"
    ossl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
    ossl x509 -req -in "$1.csr" -CA "$issuer.crt" -CAkey "$issuer.key" -set_serial "0x$(ossl_serial)" -days 3650 -sha256 \
        -extfile "$1.ext" -extensions v3 -out "$1.crt"
    cat "$1.crt" > "$1.chain"
    [ "$issuer" = ca ] || cat "$issuer.chain" >> "$1.chain"
    for kind in server client; do
        l="via-$1-$kind"
        case $kind in server) cn=localhost ;; *) cn=tls-client ;; esac
        printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = %s\n' "$cn" > "$l.cnf"
        ossl ecparam -name prime256v1 -genkey -noout -out "../$l.key"
        ossl req -new -key "../$l.key" -out "$l.csr" -config "$l.cnf"
        ossl x509 -req -in "$l.csr" -CA "$1.crt" -CAkey "$1.key" -set_serial "0x$(ossl_serial)" -days 825 -sha256 \
            -extfile ca.cnf -extensions "$kind" -out "$l.leaf"
        cat "$l.leaf" "$1.chain" > "../$l.crt"
    done
    cp "$1.crt" "../$1.crt"
}
ossl_serial() { "$OPENSSL" rand -hex 8 | sed 's/^./4/'; }
ica ica-plain       -                      -
ica ica-tls         serverAuth,clientAuth  -
ica ica-server      serverAuth             -
ica ica-any         anyExtendedKeyUsage    -
ica ica-email       emailProtection        -
ica ica-nc          -                      'excluded;DNS:localhost'
ica ica-nc-critical -                      'critical,excluded;DNS:localhost'
ica ica-under-email -                      -                                 ica-email

cp ca.crt other-ca.crt eku-ca.crt small-ca.crt ..
mkdir -p ../ünïcode
cp ca.crt ../client.crt ../client.key ../revoked.crl ../ünïcode/
cd .. && rm -rf work
chmod 0644 ./*.crt ./*.key ./*.der ./*.crl ./*.endpoint crldir/* ünïcode/*
echo "$GENERATION" > .generation
echo "gen-certs: wrote $(ls | wc -l | tr -d ' ') entries to out/test-certs"
