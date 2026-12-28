/* The C @kama/tls writes itself. See ktls.h for the model: Mbed TLS reads and writes memory buffers, and kama
   moves the bytes. Nothing here allocates on the hot path but those two buffers, which a session has only while they hold
   bytes (ktls_buffer_settle). */

/* The RFC 5929 end-point hash needs the certificate's signature hash, which Mbed TLS 4 keeps in a private
   field, and whether a server asked for a client certificate, or a handshake resumed a session, is known only to
   the private handshake state (ssl_misc.h, on the include path because kama puts every C source directory there).
   So are a session's version and its ticket's lifetime. This file, and only this file, reads them. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "ktls.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/asn1.h>
#include <mbedtls/error.h>
#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <mbedtls/ssl_ticket.h>
#include <mbedtls/threading.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "ssl_misc.h"
/* Whether AES runs in hardware, asked as TF-PSA-Crypto asks for itself (ktls_aes_fast). */
#include "aesce.h"
#include "aesni.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCertificate.h>
#include <Security/SecPolicy.h>
#include <Security/SecTrustSettings.h>
#endif
#endif

/* tlsExporter() (RFC 9266) is mbedtls_ssl_export_keying_material: a configuration without it has no binding. */
#if !defined(MBEDTLS_SSL_KEYING_MATERIAL_EXPORT)
#error "MBEDTLS_SSL_KEYING_MATERIAL_EXPORT is off: TlsStream.tlsExporter() (RFC 9266 tls-exporter) needs it"
#endif

/* 0-RTT data can be replayed, so ktls neither sends nor accepts it (ktls_config_new). But a server has to skip what a client
   sends with another server's ticket (ktls_skip_early_data), and Mbed TLS has that code under this option alone. */
#if !defined(MBEDTLS_SSL_EARLY_DATA)
#error "MBEDTLS_SSL_EARLY_DATA is off: a client that sends early data would lose its connection to a ktls server"
#endif
/* Session resumption (TlsConfig.sessionTickets) is TLS 1.3 tickets with a fresh (EC)DHE. Never pure PSK, which gives up
   forward secrecy (ktls_mbedtls_user_config.h). */
#if defined(MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED)
#error "MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED is on: a resumed session must keep forward secrecy (psk_dhe_ke only)"
#endif
#if !defined(MBEDTLS_SSL_SESSION_TICKETS) || !defined(MBEDTLS_SSL_TICKET_C) || !defined(MBEDTLS_HAVE_TIME) || \
    !defined(MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL_ENABLED)
#error "TlsConfig.sessionTickets needs MBEDTLS_SSL_SESSION_TICKETS, MBEDTLS_SSL_TICKET_C, MBEDTLS_HAVE_TIME and psk_dhe_ke"
#endif

/* ---- process setup -------------------------------------------------------------------------------------- */

static atomic_int ktls_ready = 0;

int32_t ktls_init(void)
{
    if (atomic_load_explicit(&ktls_ready, memory_order_acquire)) return 0;
    psa_status_t status = psa_crypto_init();
    if (status != PSA_SUCCESS) return (int32_t)status;
    atomic_store_explicit(&ktls_ready, 1, memory_order_release);
    return 0;
}

const uint8_t *ktls_version(void) { return (const uint8_t *)mbedtls_version_get_string(); }

size_t ktls_strlen(const uint8_t *s) { return strlen((const char *)s); }

static size_t ktls_copy_out(const void *src, size_t len, uint8_t *buf, size_t cap)
{
    if (buf != NULL && cap > 0 && len > 0) memcpy(buf, src, len < cap ? len : cap);
    return len;
}

/* ---- configuration -------------------------------------------------------------------------------------- */

static int ktls_sni_seen(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *name, size_t len);
static int ktls_issue_ticket(void *p, const mbedtls_ssl_session *session, unsigned char *start, const unsigned char *end,
                             size_t *tlen, uint32_t *lifetime);
static int ktls_accept_ticket(void *p, mbedtls_ssl_session *session, unsigned char *buf, size_t len);
static int ktls_sig_algs_seen(mbedtls_ssl_context *ssl);
static int32_t ktls_change_begin(ktls_config *c);
static int32_t ktls_change_end(ktls_config *c, int32_t rc);

#define KTLS_MAX_ALPN 8

/* What a session may negotiate. Mbed TLS's defaults also hold CBC, CCM-8, ARIA and Camellia suites, Brainpool curves,
   and finite-field groups whose arithmetic a client can make a server do (SECURITY_AUDIT.md S-17). So these lists are
   both the default and the most a caller can have: a setter keeps some of a list, and never adds to it. Each is in
   the order ktls offers it. Every suite has forward secrecy and an AEAD. */
#define KTLS_SUITES 9
#define KTLS_GROUPS 5
#define KTLS_SIG_ALGS 9

/* AES-GCM first where the CPU has AES and carry-less multiply, else ChaCha20-Poly1305, which is then the faster of the
   two. Both orders hold the same suites. */
static const uint16_t ktls_suites_aes_first[KTLS_SUITES] = {
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
};
static const uint16_t ktls_suites_chacha_first[KTLS_SUITES] = {
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
};
static const uint16_t ktls_groups[KTLS_GROUPS] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_X448,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP521R1
};
/* Mbed TLS's default for TLS 1.3 and 1.2 together, spelled out so that an upgrade cannot lengthen it. */
static const uint16_t ktls_sig_algs[KTLS_SIG_ALGS] = {
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP384R1_SHA384,
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP521R1_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA384,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA384,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA256
};

/* A configuration's id, never reused in the process: a client's ticket is bound to the configuration it was made
   through, and an address can be reused. */
static _Atomic uint64_t ktls_config_ids = 0;

/* One identity: a certificate chain and the private key that pairs with its first certificate. A server may hold
   several, in the order they were loaded, and serves each handshake the one whose certificate names the host the
   client asked for (ktls_sni_seen); a client holds one. */
typedef struct ktls_identity {
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    struct ktls_identity *next;
} ktls_identity;

struct ktls_config {
    atomic_int refs;
#if defined(MBEDTLS_THREADING_C)
    mbedtls_threading_mutex_t lock;   /* held by every setter and by a session's freeze (ktls_lock) */
#endif
    int32_t frozen;               /* set, under the lock, when the first session is made from it */
    int32_t server;
    int32_t cn_fallback;          /* a certificate without a subjectAltName is named by its CN (ktls_cert_covers) */
    int32_t verify;               /* 0 none, 1 chain only, 2 chain and name; a server's 3 asks without requiring */
    mbedtls_ssl_config conf;
    mbedtls_x509_crt trust;
    int32_t trust_loaded;
    mbedtls_x509_crl crl;         /* every CRL loaded, a chain of them */
    int32_t crl_loaded;
    int32_t crl_complete;         /* OpenSSL's CRL_CHECK_ALL: every certificate in the chain needs its issuer's CRL */
    ktls_identity *identities;    /* complete identities, in load order; the first is the default */
    ktls_identity *pending;       /* a chain loaded by certificate_chain, waiting for its key */
    char *alpn[KTLS_MAX_ALPN + 1];  /* NULL-terminated, as mbedtls_ssl_conf_alpn_protocols wants */
    int32_t alpn_count;
    int suites[KTLS_SUITES + 1];            /* what this configuration negotiates, each list ending in a 0 */
    uint16_t groups[KTLS_GROUPS + 1];
    uint16_t sig_algs[KTLS_SIG_ALGS + 1];
    uint64_t id;                  /* from ktls_config_ids */
    uint32_t ticket_lifetime;     /* seconds; 0 until ktls_config_session_tickets */
    mbedtls_ssl_ticket_context tickets;   /* a server's ticket keys; ssl_ticket.c locks its own state */
};

/* Whether a certificate carries nameConstraints (2.5.29.30). Mbed TLS does not enforce them: it refuses to parse a
   certificate that marks them critical, and skips them in silence otherwise, with no flag in ext_types. So the raw
   extensions are read again here. The parser has already read them once, and any that do not read the same way count
   as constraints, so a mistake refuses rather than accepts. */
static int ktls_name_constrained(const mbedtls_x509_crt *crt)
{
    unsigned char *p = crt->v3_ext.p;
    if (p == NULL || crt->v3_ext.len == 0) return 0;
    const unsigned char *end = p + crt->v3_ext.len;
    size_t len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return 1;
    while (p < end) {
        if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return 1;
        unsigned char *next = p + len;
        if (mbedtls_asn1_get_tag(&p, next, &len, MBEDTLS_ASN1_OID) != 0) return 1;
        if (len == MBEDTLS_OID_SIZE(MBEDTLS_OID_NAME_CONSTRAINTS) && memcmp(p, MBEDTLS_OID_NAME_CONSTRAINTS, len) == 0) return 1;
        p = next;
    }
    return 0;
}

/* What a CA certificate may not do for this chain, the trust anchor included. Mbed TLS checks neither of these, so
   without them a CA restricted to some names, or to signing mail, could issue for any server (SECURITY_AUDIT.md T3 and
   S-7).
   - Name constraints are refused whole, even when they permit the name, until they can be enforced.
   - An extendedKeyUsage must allow what the leaf is used for: a server's certificate at a client, and a client's at a
     server. A CA without one is not restricted. */
static uint32_t ktls_ca_limits(const ktls_config *c, const mbedtls_x509_crt *ca)
{
    uint32_t flags = 0;
    if (ktls_name_constrained(ca)) flags |= KTLS_BADCERT_NAME_CONSTRAINTS;
    int rc = c->server
        ? mbedtls_x509_crt_check_extended_key_usage(ca, MBEDTLS_OID_CLIENT_AUTH, MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH))
        : mbedtls_x509_crt_check_extended_key_usage(ca, MBEDTLS_OID_SERVER_AUTH, MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH));
    if (rc != 0) flags |= (uint32_t)MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    return flags;
}

/* Called by Mbed TLS for each certificate of the chain it built, the trust anchor included, with that
   certificate's verification flags so far: for a server's session directly, and for a client's through
   ktls_verify_session_cb, which decides whether the leaf names the server.

   Complete revocation (OpenSSL's X509_V_FLAG_CRL_CHECK_ALL, which libpq sets once it has loaded a CRL): every
   certificate needs a CRL from its issuer among those loaded, the trust anchor too (its issuer is itself). Mbed
   TLS checks a certificate against its issuer's CRL when it has one and lets it pass when it has none; this
   marks the latter KTLS_BADCERT_NO_CRL. */
static int ktls_verify_cb(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    const ktls_config *c = ctx;
    if (depth > 0) *flags |= ktls_ca_limits(c, crt);
    /* With no CRL loaded at all, nothing is covered: OpenSSL fails such a chain too ("unable to get certificate CRL"),
       as libpq sees when sslcrldir names a directory that holds none. */
    if (c->crl_complete) {
        int covered = 0;
        for (const mbedtls_x509_crl *crl = &c->crl; crl != NULL && !covered; crl = crl->next) {
            covered = crl->version != 0 && crl->issuer_raw.len == crt->issuer_raw.len &&
                      memcmp(crl->issuer_raw.p, crt->issuer_raw.p, crt->issuer_raw.len) == 0;
        }
        if (!covered) *flags |= KTLS_BADCERT_NO_CRL;
    }
    return 0;
}

static void ktls_config_apply_verify(ktls_config *c)
{
    int authmode = c->verify == 0 ? MBEDTLS_SSL_VERIFY_NONE
                 : c->verify == 3 ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_REQUIRED;
    mbedtls_ssl_conf_authmode(&c->conf, authmode);
    mbedtls_ssl_conf_verify(&c->conf, ktls_verify_cb, c);
}

int32_t ktls_aes_fast(void)
{
#if defined(MBEDTLS_AESNI_HAVE_CODE)
    return mbedtls_aesni_has_support(MBEDTLS_AESNI_AES) && mbedtls_aesni_has_support(MBEDTLS_AESNI_CLMUL);
#elif defined(MBEDTLS_AESCE_HAVE_CODE)
    return MBEDTLS_AESCE_HAS_SUPPORT() ? 1 : 0;   /* detected on Linux; everywhere else on Arm it is taken as present */
#else
    return 0;
#endif
}

size_t ktls_suite_order(int32_t aes_fast, uint16_t *buf, size_t cap)
{
    const uint16_t *all = aes_fast ? ktls_suites_aes_first : ktls_suites_chacha_first;
    for (size_t i = 0; i < KTLS_SUITES && i < cap; i++) buf[i] = all[i];
    return KTLS_SUITES;
}

/* Marks in `keep` which of `all` the caller's `only` names. An empty `only`, or a value `all` does not hold, is refused. */
static int32_t ktls_subset(const uint16_t *all, size_t count, const uint16_t *only, size_t n, uint8_t *keep)
{
    memset(keep, 0, count);
    if (n == 0) return KTLS_ERR_INPUT;
    for (size_t i = 0; i < n; i++) {
        size_t at = 0;
        while (at < count && all[at] != only[i]) at++;
        if (at == count) return KTLS_ERR_INPUT;
        keep[at] = 1;
    }
    return 0;
}

static int32_t ktls_config_suites_locked(ktls_config *c, const uint16_t *only, size_t n)
{
    uint16_t all[KTLS_SUITES];
    uint8_t keep[KTLS_SUITES];
    ktls_suite_order(ktls_aes_fast(), all, KTLS_SUITES);
    int32_t rc = ktls_subset(all, KTLS_SUITES, only, n, keep);
    if (rc != 0) return rc;
    size_t k = 0;
    for (size_t i = 0; i < KTLS_SUITES; i++) if (keep[i]) c->suites[k++] = all[i];
    c->suites[k] = 0;
    mbedtls_ssl_conf_ciphersuites(&c->conf, c->suites);
    return 0;
}

int32_t ktls_config_suites(ktls_config *c, const uint16_t *only, size_t n)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_suites_locked(c, only, n));
}

static int32_t ktls_config_groups_locked(ktls_config *c, const uint16_t *only, size_t n)
{
    uint8_t keep[KTLS_GROUPS];
    int32_t rc = ktls_subset(ktls_groups, KTLS_GROUPS, only, n, keep);
    if (rc != 0) return rc;
    size_t k = 0;
    for (size_t i = 0; i < KTLS_GROUPS; i++) if (keep[i]) c->groups[k++] = ktls_groups[i];
    c->groups[k] = MBEDTLS_SSL_IANA_TLS_GROUP_NONE;
    mbedtls_ssl_conf_groups(&c->conf, c->groups);
    return 0;
}

int32_t ktls_config_groups(ktls_config *c, const uint16_t *only, size_t n)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_groups_locked(c, only, n));
}

static int32_t ktls_config_sig_algs_locked(ktls_config *c, const uint16_t *only, size_t n)
{
    uint8_t keep[KTLS_SIG_ALGS];
    int32_t rc = ktls_subset(ktls_sig_algs, KTLS_SIG_ALGS, only, n, keep);
    if (rc != 0) return rc;
    size_t k = 0;
    for (size_t i = 0; i < KTLS_SIG_ALGS; i++) if (keep[i]) c->sig_algs[k++] = ktls_sig_algs[i];
    c->sig_algs[k] = MBEDTLS_TLS_SIG_NONE;
    mbedtls_ssl_conf_sig_algs(&c->conf, c->sig_algs);
    return 0;
}

int32_t ktls_config_sig_algs(ktls_config *c, const uint16_t *only, size_t n)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_sig_algs_locked(c, only, n));
}

/* Whether the lists leave a protocol version anything to negotiate, when `max` is the newest version still allowed.
   - TLS 1.3 needs one of its suites and a signature algorithm its CertificateVerify may use, which RSA PKCS#1 v1.5 is not.
   - A TLS 1.2 suite names the key it is signed with, so TLS 1.2 needs a suite and a signature algorithm for the same kind
     of key. For RSA that is PKCS#1 v1.5. RSA-PSS does as well for a client whose ClientHello offers TLS 1.3 too: only
     then does Mbed TLS name it, and accept it from a TLS 1.2 server (RFC 8446, section 4.2.3). It never signs with it.
   - A TLS 1.2 server that asks for a certificate names in its request only what Mbed TLS can check there, which is SHA-256
     and SHA-384 (SECURITY_AUDIT.md S-20). A request that names nothing is malformed. */
static int ktls_version_usable(const ktls_config *c, mbedtls_ssl_protocol_version version, mbedtls_ssl_protocol_version max)
{
    int ecdsa = 0, pss = 0, pkcs1 = 0, checkable = 0;
    for (const uint16_t *a = c->sig_algs; *a != MBEDTLS_TLS_SIG_NONE; a++) {
        switch (*a) {
            case MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256:
            case MBEDTLS_TLS1_3_SIG_ECDSA_SECP384R1_SHA384:
            case MBEDTLS_TLS1_3_SIG_ECDSA_SECP521R1_SHA512: ecdsa = 1; break;
            case MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256:
            case MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA384:
            case MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA512: pss = 1; break;
            default: pkcs1 = 1; break;
        }
        switch (*a) {
            case MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256:
            case MBEDTLS_TLS1_3_SIG_ECDSA_SECP384R1_SHA384:
            case MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA256:
            case MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA384: checkable = 1; break;
            default: break;
        }
    }
    if (version == MBEDTLS_SSL_VERSION_TLS1_2) {
        if (c->server && c->conf.authmode != MBEDTLS_SSL_VERIFY_NONE && !checkable) return 0;
        if (!c->server && max == MBEDTLS_SSL_VERSION_TLS1_3 && pss) pkcs1 = 1;
    }
    for (const int *id = c->suites; *id != 0; id++) {
        const mbedtls_ssl_ciphersuite_t *suite = mbedtls_ssl_ciphersuite_from_id(*id);
        if (suite == NULL || suite->min_tls_version != version) continue;
        if (version == MBEDTLS_SSL_VERSION_TLS1_3 && (ecdsa || pss)) return 1;
        if (suite->key_exchange == MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA && ecdsa) return 1;
        if (suite->key_exchange == MBEDTLS_KEY_EXCHANGE_ECDHE_RSA && pkcs1) return 1;
    }
    return 0;
}

/* Before the first session freezes the configuration: a version that its lists leave nothing for is not offered. A
   client that offered TLS 1.3 with no TLS 1.3 suite would fail against every server that chose it. */
static int32_t ktls_config_settle_versions(ktls_config *c)
{
    mbedtls_ssl_protocol_version min = c->conf.min_tls_version, max = c->conf.max_tls_version;
    if (max == MBEDTLS_SSL_VERSION_TLS1_3 && !ktls_version_usable(c, max, max)) max = MBEDTLS_SSL_VERSION_TLS1_2;
    if (min == MBEDTLS_SSL_VERSION_TLS1_2 && !ktls_version_usable(c, min, max)) min = MBEDTLS_SSL_VERSION_TLS1_3;
    if (min > max) return KTLS_ERR_NO_VERSION;
    mbedtls_ssl_conf_min_tls_version(&c->conf, min);
    mbedtls_ssl_conf_max_tls_version(&c->conf, max);
    return 0;
}

ktls_config *ktls_config_new(int32_t server)
{
    if (ktls_init() != 0) return NULL;
    ktls_config *c = calloc(1, sizeof *c);
    if (c == NULL) return NULL;
#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_init(&c->lock);
#endif
    atomic_init(&c->refs, 1);
    c->id = atomic_fetch_add_explicit(&ktls_config_ids, 1, memory_order_relaxed) + 1;
    c->server = server ? 1 : 0;
    c->verify = server ? 0 : 2;   /* a client verifies chain and name unless told otherwise */
    mbedtls_ssl_config_init(&c->conf);
    mbedtls_x509_crt_init(&c->trust);
    mbedtls_x509_crl_init(&c->crl);
    mbedtls_ssl_ticket_init(&c->tickets);
    if (mbedtls_ssl_config_defaults(&c->conf, c->server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        ktls_config_release(c);
        return NULL;
    }
    mbedtls_ssl_conf_early_data(&c->conf, MBEDTLS_SSL_EARLY_DATA_DISABLED);   /* never sent, never accepted: no setter changes it */
    ktls_config_apply_verify(c);
    ktls_config_suites_locked(c, ktls_suites_aes_first, KTLS_SUITES);   /* all of each list, in its own order */
    ktls_config_groups_locked(c, ktls_groups, KTLS_GROUPS);
    ktls_config_sig_algs_locked(c, ktls_sig_algs, KTLS_SIG_ALGS);
    if (c->server) {
        mbedtls_ssl_conf_sni(&c->conf, ktls_sni_seen, NULL);
        mbedtls_ssl_conf_cert_cb(&c->conf, ktls_sig_algs_seen);
        /* Under TLS 1.2 too a server takes the client's first suite that it allows, as Mbed TLS does under TLS 1.3. Every
           suite here is strong, and the client knows whether its own AES is fast. */
        mbedtls_ssl_conf_preference_order(&c->conf, MBEDTLS_SSL_SRV_CIPHERSUITE_ORDER_CLIENT);
    }
    /* TLS 1.3 resumes only with a fresh (EC)DHE. A client offers no PSK mode at all until it opts in to tickets
       (ktls_config_session_tickets), so servers send it none; and it asks for no TLS 1.2 ticket, because TLS 1.2
       resumption is not offered. */
    mbedtls_ssl_conf_tls13_key_exchange_modes(&c->conf, c->server ? MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ALL
                                                                   : MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
    if (!c->server) mbedtls_ssl_conf_session_tickets(&c->conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    return c;
}

void ktls_config_retain(ktls_config *c) { atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed); }

static ktls_identity *ktls_identity_new(void)
{
    ktls_identity *id = calloc(1, sizeof *id);
    if (id == NULL) return NULL;
    mbedtls_x509_crt_init(&id->cert);
    mbedtls_pk_init(&id->key);
    return id;
}

static void ktls_identity_free(ktls_identity *id)
{
    if (id == NULL) return;
    mbedtls_x509_crt_free(&id->cert);
    mbedtls_pk_free(&id->key);
    free(id);
}

void ktls_config_release(ktls_config *c)
{
    if (c == NULL) return;
    if (atomic_fetch_sub_explicit(&c->refs, 1, memory_order_acq_rel) != 1) return;
    mbedtls_ssl_config_free(&c->conf);
    mbedtls_x509_crt_free(&c->trust);
    mbedtls_x509_crl_free(&c->crl);
    for (ktls_identity *id = c->identities; id != NULL;) { ktls_identity *next = id->next; ktls_identity_free(id); id = next; }
    ktls_identity_free(c->pending);
    for (int32_t i = 0; i < c->alpn_count; i++) free(c->alpn[i]);
    mbedtls_ssl_ticket_free(&c->tickets);
#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_free(&c->lock);
#endif
    free(c);
}

/* share() puts one configuration in several isolates' hands, so a setter on one can run while a setter on another
   changes the same fields, or while a session is being made from it. So every setter holds the configuration's lock
   around its frozen check and its change, ktls_config_trust_count holds it to read, and ktls_session_new holds it
   around its checks and the freeze. A frozen configuration never changes again, so a session reads it, and its
   callbacks read it, without the lock. The lock is one of Mbed TLS's mutexes, so it follows MBEDTLS_THREADING_* to
   whatever platform the package is built for; a build without threading has a single thread and needs none.
   A setter's body runs between ktls_change_begin and ktls_change_end. Most are a …_locked function the public one
   wraps, so their early returns stay as they were. */
static int32_t ktls_lock(ktls_config *c)
{
#if defined(MBEDTLS_THREADING_C)
    return mbedtls_mutex_lock(&c->lock);
#else
    (void)c;
    return 0;
#endif
}

static void ktls_unlock(ktls_config *c)
{
#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_unlock(&c->lock);
#else
    (void)c;
#endif
}

/* 0 holding the lock, with the configuration still open to change; otherwise not holding it, and the reason. */
static int32_t ktls_change_begin(ktls_config *c)
{
    int32_t rc = ktls_lock(c);
    if (rc != 0) return rc;
    if (c->frozen) { ktls_unlock(c); return KTLS_ERR_FROZEN; }
    return 0;
}

static int32_t ktls_change_end(ktls_config *c, int32_t rc)
{
    ktls_unlock(c);
    return rc;
}

static int32_t ktls_config_verify_locked(ktls_config *c, int32_t mode)
{
    if (mode < 0 || mode > 3 || (mode == 3 && !c->server)) return KTLS_ERR_INPUT;
    /* A server that issues tickets asks for no client certificate (ktls_config_session_tickets says why). */
    if (c->server && mode != 0 && c->ticket_lifetime != 0) return KTLS_ERR_INPUT;
    c->verify = mode;
    ktls_config_apply_verify(c);
    return 0;
}

int32_t ktls_config_verify(ktls_config *c, int32_t mode)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_verify_locked(c, mode));
}

/* Mbed TLS's file loaders open a path with fopen, which on Windows reads it in the ANSI code page, so a UTF-8 path
   that is not ASCII names no file there. These read a file as mbedtls_pk_load_file does (no stdio buffer, a NUL
   appended and counted when the data looks like PEM, the bytes wiped before they are freed) and hand the bytes to
   the parser Mbed TLS's own file loader would, so every answer stays the same but one: a CA, certificate or CRL file that
   cannot be read is X509_FILE_IO_ERROR, where Mbed TLS says PK_FILE_IO_ERROR as for a key (SECURITY_AUDIT.md S-26). */
static FILE *ktls_fopen(const char *path)
{
#if defined(_WIN32)
    int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (len <= 0) return NULL;
    wchar_t *wide = malloc((size_t)len * sizeof *wide);
    if (wide == NULL) return NULL;
    FILE *f = NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, len) == len) f = _wfopen(wide, L"rb");
    free(wide);
    return f;
#else
    return fopen(path, "rb");
#endif
}

static int ktls_load_file(const char *path, unsigned char **buf, size_t *n)
{
    FILE *f = ktls_fopen(path);
    if (f == NULL) return MBEDTLS_ERR_PK_FILE_IO_ERROR;
    setbuf(f, NULL);   /* a key must not linger in a stdio buffer, which cannot be wiped */
    long size = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return MBEDTLS_ERR_PK_FILE_IO_ERROR; }
    *n = (size_t)size;
    if ((*buf = calloc(1, *n + 1)) == NULL) { fclose(f); return MBEDTLS_ERR_PK_ALLOC_FAILED; }
    if (fread(*buf, 1, *n, f) != *n) {
        fclose(f);
        mbedtls_platform_zeroize(*buf, *n);
        free(*buf);
        return MBEDTLS_ERR_PK_FILE_IO_ERROR;
    }
    fclose(f);
    (*buf)[*n] = '\0';
    if (strstr((const char *)*buf, "-----BEGIN ") != NULL) ++*n;
    return 0;
}

static void ktls_unload_file(unsigned char *buf, size_t n)
{
    mbedtls_platform_zeroize(buf, n);
    free(buf);
}

/* ktls_load_file for a file of certificates or CRLs. */
static int ktls_load_x509_file(const char *path, unsigned char **buf, size_t *n)
{
    int rc = ktls_load_file(path, buf, n);
    return rc == MBEDTLS_ERR_PK_FILE_IO_ERROR ? MBEDTLS_ERR_X509_FILE_IO_ERROR : rc;
}

static int ktls_crt_parse_file(mbedtls_x509_crt *chain, const char *path)
{
    unsigned char *buf;
    size_t n;
    int rc = ktls_load_x509_file(path, &buf, &n);
    if (rc != 0) return rc;
    rc = mbedtls_x509_crt_parse(chain, buf, n);
    ktls_unload_file(buf, n);
    return rc;
}

static int ktls_crl_parse_file(mbedtls_x509_crl *chain, const char *path)
{
    unsigned char *buf;
    size_t n;
    int rc = ktls_load_x509_file(path, &buf, &n);
    if (rc != 0) return rc;
    rc = mbedtls_x509_crl_parse(chain, buf, n);
    ktls_unload_file(buf, n);
    return rc;
}

static int ktls_pk_parse_keyfile(mbedtls_pk_context *key, const char *path, const char *password)
{
    unsigned char *buf;
    size_t n;
    int rc = ktls_load_file(path, &buf, &n);
    if (rc != 0) return rc;
    rc = mbedtls_pk_parse_key(key, buf, n, (const unsigned char *)password, password != NULL ? strlen(password) : 0);
    ktls_unload_file(buf, n);
    return rc;
}

static void ktls_config_apply_trust(ktls_config *c)
{
    mbedtls_ssl_conf_ca_chain(&c->conf, c->trust_loaded ? &c->trust : NULL, c->crl_loaded ? &c->crl : NULL);
}

static int32_t ktls_config_trust_file_locked(ktls_config *c, const char *path)
{
    int rc = ktls_crt_parse_file(&c->trust, path);
    if (rc < 0) return rc;
    c->trust_loaded = 1;
    ktls_config_apply_trust(c);
    return rc;   /* > 0: that many certificates in the file could not be parsed and were skipped */
}

int32_t ktls_config_trust_file(ktls_config *c, const char *path)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_trust_file_locked(c, path));
}

/* Whether bytes are PEM text (they hold a "-----BEGIN" line) rather than DER. */
static int ktls_is_pem(const uint8_t *data, size_t len)
{
    static const char begin[] = "-----BEGIN";
    for (size_t i = 0; i + (sizeof begin - 1) <= len; i++) if (memcmp(data + i, begin, sizeof begin - 1) == 0) return 1;
    return 0;
}

/* PEM parsing wants the buffer NUL-terminated, with the NUL counted in the length. */
static uint8_t *ktls_terminated(const uint8_t *buf, size_t len)
{
    uint8_t *copy = malloc(len + 1);
    if (copy == NULL) return NULL;
    if (len > 0) memcpy(copy, buf, len);
    copy[len] = 0;
    return copy;
}

static int32_t ktls_config_trust_pem_locked(ktls_config *c, const uint8_t *pem, size_t len)
{
    uint8_t *copy = ktls_terminated(pem, len);
    if (copy == NULL) return KTLS_ERR_NOMEM;
    int rc = mbedtls_x509_crt_parse(&c->trust, copy, len + 1);
    free(copy);
    if (rc < 0) return rc;
    c->trust_loaded = 1;
    ktls_config_apply_trust(c);
    return rc;
}

int32_t ktls_config_trust_pem(ktls_config *c, const uint8_t *pem, size_t len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_trust_pem_locked(c, pem, len));
}

#if defined(_WIN32)
/* Windows keeps no CA bundle file, so trustSystem() imports the roots its certificate store trusts, as curl's
   --ca-native and rustls-native-certs do: the ROOT store (not the CA store, whose intermediates would become trust
   anchors), each root only when Windows allows it for server authentication, and none the Disallowed store holds.

   An import cannot carry what Windows' own verifier applies beyond the store: a root distrusted only for
   certificates issued after a date, and a root Windows would download the first time its chain builder needs one
   (automatic root update), which the ROOT store lacks until then. SSL_CERT_FILE names a bundle instead. */
int32_t ktls_win_root_kept(const void *cert, void *disallowed)
{
    PCCERT_CONTEXT crt = cert;
    /* The usages are the intersection of the certificate's EKU extension and the EKU property the store gives it.
       None listed means every use when Windows says CRYPT_E_NOT_FOUND, and no use otherwise: an empty property is
       how a root is turned off for every purpose. */
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(crt, 0, NULL, &size)) return 0;
    CERT_ENHKEY_USAGE *usage = malloc(size);
    if (usage == NULL) return KTLS_ERR_NOMEM;
    int32_t kept = 0;
    SetLastError(0);
    if (CertGetEnhancedKeyUsage(crt, 0, usage, &size)) {
        if (usage->cUsageIdentifier == 0) kept = GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
        for (DWORD i = 0; i < usage->cUsageIdentifier && !kept; i++) {
            kept = strcmp(usage->rgpszUsageIdentifier[i], szOID_PKIX_KP_SERVER_AUTH) == 0;
        }
    }
    free(usage);
    if (kept && disallowed != NULL) {
        PCCERT_CONTEXT found = CertFindCertificateInStore(disallowed, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                          CERT_FIND_EXISTING, crt, NULL);
        if (found != NULL) {
            CertFreeCertificateContext(found);
            kept = 0;
        }
    }
    return kept;
}

static int32_t ktls_config_trust_windows_locked(ktls_config *c)
{
    HCERTSTORE roots = CertOpenSystemStoreW(0, L"ROOT");
    HCERTSTORE disallowed = CertOpenSystemStoreW(0, L"Disallowed");
    int32_t rc = roots != NULL && disallowed != NULL ? 0 : KTLS_ERR_SYSTEM_STORE;
    int32_t kept = 0, skipped = 0;
    PCCERT_CONTEXT cert = NULL;
    while (rc == 0 && (cert = CertEnumCertificatesInStore(roots, cert)) != NULL) {
        int32_t keep = ktls_win_root_kept(cert, disallowed);
        if (keep < 0) {
            rc = keep;
            CertFreeCertificateContext(cert);
        } else if (keep) {
            if (mbedtls_x509_crt_parse_der(&c->trust, cert->pbCertEncoded, cert->cbCertEncoded) == 0) kept++;
            else skipped++;
        }
    }
    if (disallowed != NULL) CertCloseStore(disallowed, 0);
    if (roots != NULL) CertCloseStore(roots, 0);
    if (rc != 0) return rc;
    if (kept == 0) return KTLS_ERR_SYSTEM_STORE;
    c->trust_loaded = 1;
    ktls_config_apply_trust(c);
    return skipped;
}

int32_t ktls_config_trust_windows(ktls_config *c)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_trust_windows_locked(c));
}
#endif

#if defined(__APPLE__) && TARGET_OS_OSX
/* On macOS, trustSystem() imports the roots that the trust settings allow for a TLS server, as rustls-native-certs does. Its
   /etc/ssl/cert.pem is a file of OpenBSD's from 2021, which Apple does not keep current (SECURITY_AUDIT.md S-25).

   A certificate may have settings in three domains: the user's, the administrator's and the system's own, which are Apple's
   roots. Each is an array of dictionaries. A dictionary has a result (trust, deny, or neither) and may limit it to a policy,
   an application, a host or a key usage. SecTrustSettings.h has the rules, and the first domain with something to say wins.

   An import cannot carry a limit to a host or an application. So a trust with such a limit is not given, and a denial with
   one is a denial for all. Nor can it carry what the system's verifier applies beyond the settings: a denied intermediate, or
   a root distrusted only for certificates issued after a date. */

/* Whether a dictionary bears on a TLS server's certificate: it names no policy, or the TLS one, and not for clients alone. */
static int ktls_mac_for_tls(CFDictionaryRef usage)
{
    const void *policy = CFDictionaryGetValue(usage, kSecTrustSettingsPolicy);
    if (policy == NULL) return 1;
    CFDictionaryRef of = SecPolicyCopyProperties((SecPolicyRef)policy);
    if (of == NULL) return 0;
    const void *oid = CFDictionaryGetValue(of, kSecPolicyOid);
    const void *client = CFDictionaryGetValue(of, kSecPolicyClient);
    int tls = oid != NULL && CFEqual(oid, kSecPolicyAppleSSL) && (client == NULL || !CFEqual(client, kCFBooleanTrue));
    CFRelease(of);
    /* The settings file tells the two TLS policies apart by a name of its own, which no header has. */
    const void *name = CFDictionaryGetValue(usage, CFSTR("kSecTrustSettingsPolicyName"));
    return tls && (name == NULL || !CFEqual(name, CFSTR("sslClient")));
}

/* Whether a dictionary's result holds only for a host, an application, or key usages without certificate signing. */
static int ktls_mac_limited(CFDictionaryRef usage)
{
    if (CFDictionaryContainsKey(usage, kSecTrustSettingsPolicyString)) return 1;
    if (CFDictionaryContainsKey(usage, kSecTrustSettingsApplication)) return 1;
    const void *given = CFDictionaryGetValue(usage, kSecTrustSettingsKeyUsage);
    SInt32 bits = 0;
    return given != NULL && (!CFNumberGetValue(given, kCFNumberSInt32Type, &bits) ||
                             ((uint32_t)bits & kSecTrustSettingsKeyUseSignCert) == 0);
}

/* What one domain says of a certificate: 1 trusted, -1 denied, 0 nothing. `root` is whether it is self-issued. A denial
   counts wherever it stands in the array. */
static int ktls_mac_says(CFArrayRef settings, int root)
{
    CFIndex n = CFArrayGetCount(settings);
    if (n == 0) return root;   /* "always trust this root", which means nothing for another certificate */
    int says = 0;
    for (CFIndex i = 0; i < n; i++) {
        CFDictionaryRef usage = CFArrayGetValueAtIndex(settings, i);
        if (!ktls_mac_for_tls(usage)) continue;
        SInt32 result = kSecTrustSettingsResultTrustRoot;   /* what a dictionary without a result means */
        const void *given = CFDictionaryGetValue(usage, kSecTrustSettingsResult);
        if (given != NULL && !CFNumberGetValue(given, kCFNumberSInt32Type, &result)) result = kSecTrustSettingsResultInvalid;
        if (result == kSecTrustSettingsResultDeny) return -1;
        SInt32 trusted = root ? kSecTrustSettingsResultTrustRoot : kSecTrustSettingsResultTrustAsRoot;
        if (result == trusted && !ktls_mac_limited(usage)) says = 1;
    }
    return says;
}

int32_t ktls_mac_root_kept(const void *cert, const void *const settings[KTLS_MAC_DOMAINS])
{
    SecCertificateRef crt = (SecCertificateRef)cert;
    CFDataRef subject = SecCertificateCopyNormalizedSubjectSequence(crt);
    CFDataRef issuer = SecCertificateCopyNormalizedIssuerSequence(crt);
    int root = subject != NULL && issuer != NULL && CFEqual(subject, issuer);
    if (subject != NULL) CFRelease(subject);
    if (issuer != NULL) CFRelease(issuer);
    for (int d = 0; d < KTLS_MAC_DOMAINS; d++) {
        int says = settings[d] != NULL ? ktls_mac_says(settings[d], root) : 0;
        if (says != 0) return says > 0;
    }
    return 0;
}

/* Adds to `kept` the DER of each certificate the settings trust. A domain with no settings at all is usual for the user and
   the administrator. Any other failure to read one is an error: what it would have turned off cannot be known. */
static int32_t ktls_mac_collect(CFMutableArrayRef kept)
{
    static const SecTrustSettingsDomain domains[KTLS_MAC_DOMAINS] = {
        kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin, kSecTrustSettingsDomainSystem };
    CFArrayRef certs[KTLS_MAC_DOMAINS] = { NULL };
    int32_t rc = 0;
    for (int d = 0; d < KTLS_MAC_DOMAINS && rc == 0; d++) {
        OSStatus status = SecTrustSettingsCopyCertificates(domains[d], &certs[d]);
        if (status != errSecSuccess && status != errSecNoTrustSettings) rc = KTLS_ERR_SYSTEM_STORE;
    }
    for (int d = 0; d < KTLS_MAC_DOMAINS && rc == 0; d++) {
        for (CFIndex i = 0; certs[d] != NULL && i < CFArrayGetCount(certs[d]) && rc == 0; i++) {
            SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(certs[d], i);
            const void *settings[KTLS_MAC_DOMAINS] = { NULL };
            for (int e = 0; e < KTLS_MAC_DOMAINS && rc == 0; e++) {
                CFArrayRef one = NULL;
                OSStatus status = certs[e] != NULL ? SecTrustSettingsCopyTrustSettings(cert, domains[e], &one) : errSecItemNotFound;
                if (status == errSecSuccess) settings[e] = one;
                else if (status != errSecItemNotFound && status != errSecNoTrustSettings) rc = KTLS_ERR_SYSTEM_STORE;
            }
            int first = 0;
            while (first < d && settings[first] == NULL) first++;   /* a domain before this one has judged it already */
            if (rc == 0 && first == d && ktls_mac_root_kept(cert, settings)) {
                CFDataRef der = SecCertificateCopyData(cert);
                if (der == NULL) rc = KTLS_ERR_NOMEM;
                else { CFArrayAppendValue(kept, der); CFRelease(der); }
            }
            for (int e = 0; e < KTLS_MAC_DOMAINS; e++) if (settings[e] != NULL) CFRelease(settings[e]);
        }
    }
    for (int d = 0; d < KTLS_MAC_DOMAINS; d++) if (certs[d] != NULL) CFRelease(certs[d]);
    return rc;
}

/* The roots are collected before the first is added, so a failure changes nothing. */
static int32_t ktls_config_trust_macos_locked(ktls_config *c)
{
    CFMutableArrayRef roots = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (roots == NULL) return KTLS_ERR_NOMEM;
    int32_t rc = ktls_mac_collect(roots);
    int32_t kept = 0, skipped = 0;
    for (CFIndex i = 0; rc == 0 && i < CFArrayGetCount(roots); i++) {
        CFDataRef der = CFArrayGetValueAtIndex(roots, i);
        if (mbedtls_x509_crt_parse_der(&c->trust, CFDataGetBytePtr(der), (size_t)CFDataGetLength(der)) == 0) kept++;
        else skipped++;
    }
    CFRelease(roots);
    if (rc != 0) return rc;
    if (kept == 0) return KTLS_ERR_SYSTEM_STORE;
    c->trust_loaded = 1;
    ktls_config_apply_trust(c);
    return skipped;
}

int32_t ktls_config_trust_macos(ktls_config *c)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_trust_macos_locked(c));
}
#endif

static int32_t ktls_config_crl_file_locked(ktls_config *c, const char *path)
{
    int rc = ktls_crl_parse_file(&c->crl, path);
    if (rc != 0) return rc;
    c->crl_loaded = 1;
    ktls_config_apply_trust(c);
    return 0;
}

int32_t ktls_config_crl_file(ktls_config *c, const char *path)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_crl_file_locked(c, path));
}

static int32_t ktls_config_crl_pem_locked(ktls_config *c, const uint8_t *data, size_t len)
{
    /* PEM wants the buffer NUL-terminated with the NUL counted; DER takes its exact length. */
    int rc;
    if (ktls_is_pem(data, len)) {
        uint8_t *copy = ktls_terminated(data, len);
        if (copy == NULL) return KTLS_ERR_NOMEM;
        rc = mbedtls_x509_crl_parse(&c->crl, copy, len + 1);
        free(copy);
    } else {
        rc = mbedtls_x509_crl_parse_der(&c->crl, data, len);
    }
    if (rc != 0) return rc;
    c->crl_loaded = 1;
    ktls_config_apply_trust(c);
    return 0;
}

int32_t ktls_config_crl_pem(ktls_config *c, const uint8_t *data, size_t len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_crl_pem_locked(c, data, len));
}

int32_t ktls_config_crl_complete(ktls_config *c, int32_t on)
{
    int32_t rc = ktls_change_begin(c);
    if (rc != 0) return rc;
    c->crl_complete = on ? 1 : 0;
    return ktls_change_end(c, 0);
}

/* A complete identity joins the configuration. The first is also Mbed TLS's own certificate: the one a handshake
   serves when the client sent no SNI, or a name no identity covers. */
static int32_t ktls_config_add_identity(ktls_config *c, ktls_identity *id)
{
    if (c->identities == NULL) {
        int rc = mbedtls_ssl_conf_own_cert(&c->conf, &id->cert, &id->key);
        if (rc != 0) return rc;
        c->identities = id;
        return 0;
    }
    ktls_identity *last = c->identities;
    while (last->next != NULL) last = last->next;
    last->next = id;
    return 0;
}

/* Whether another identity may start: not while a chain waits for its key, and not a second one for a client. */
static int32_t ktls_config_identity_may_start(const ktls_config *c)
{
    if (c->pending != NULL) return KTLS_ERR_INPUT;
    if (!c->server && c->identities != NULL) return KTLS_ERR_INPUT;
    return 0;
}

/* An identity is loaded in two steps, so a caller can tell which one failed: the certificate chain (the first
   certificate is this side's, the rest its chain), then the private key, which must decrypt with the password
   and pair with the first certificate. Only then does the identity join the configuration; until then a wrong
   key can be followed by the right one. Each step takes PEM or DER. */
static int32_t ktls_config_certificate_chain_locked(ktls_config *c, const uint8_t *data, size_t len)
{
    int rc = ktls_config_identity_may_start(c);
    if (rc != 0) return rc;
    ktls_identity *id = ktls_identity_new();
    if (id == NULL) return KTLS_ERR_NOMEM;
    if (ktls_is_pem(data, len)) {
        uint8_t *copy = ktls_terminated(data, len);
        if (copy == NULL) { ktls_identity_free(id); return KTLS_ERR_NOMEM; }
        rc = mbedtls_x509_crt_parse(&id->cert, copy, len + 1);
        free(copy);
    } else {
        rc = mbedtls_x509_crt_parse_der(&id->cert, data, len);
    }
    if (rc > 0) rc = KTLS_ERR_INPUT;   /* some certificate of a PEM chain did not parse */
    if (rc == 0 && id->cert.raw.len == 0) rc = MBEDTLS_ERR_X509_CERT_UNKNOWN_FORMAT;
    if (rc != 0) { ktls_identity_free(id); return rc; }
    c->pending = id;
    return 0;
}

int32_t ktls_config_certificate_chain(ktls_config *c, const uint8_t *data, size_t len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_certificate_chain_locked(c, data, len));
}

static int32_t ktls_config_private_key_locked(ktls_config *c, const uint8_t *data, size_t len, const uint8_t *password,
                                              size_t password_len)
{
    ktls_identity *id = c->pending;
    if (id == NULL) return KTLS_ERR_INPUT;   /* the chain comes first */
    const uint8_t *pw = password_len > 0 ? password : NULL;
    int rc;
    if (ktls_is_pem(data, len)) {
        uint8_t *copy = ktls_terminated(data, len);
        if (copy == NULL) return KTLS_ERR_NOMEM;
        rc = mbedtls_pk_parse_key(&id->key, copy, len + 1, pw, password_len);
        mbedtls_platform_zeroize(copy, len + 1);
        free(copy);
    } else {
        rc = mbedtls_pk_parse_key(&id->key, data, len, pw, password_len);
    }
    if (rc == 0 && mbedtls_pk_check_pair(&id->cert.pk, &id->key) != 0) rc = KTLS_ERR_KEY_MISMATCH;
    if (rc == 0) rc = ktls_config_add_identity(c, id);
    if (rc != 0) { mbedtls_pk_free(&id->key); mbedtls_pk_init(&id->key); return rc; }
    c->pending = NULL;
    return 0;
}

int32_t ktls_config_private_key(ktls_config *c, const uint8_t *data, size_t len, const uint8_t *password, size_t password_len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_private_key_locked(c, data, len, password, password_len));
}

/* Both steps, from files: the FILE_IO error says which could not be read, X509's the certificate and PK's the key. */
static int32_t ktls_config_identity_files_locked(ktls_config *c, const char *cert, const char *key, const char *password)
{
    int rc = ktls_config_identity_may_start(c);
    if (rc != 0) return rc;
    ktls_identity *id = ktls_identity_new();
    if (id == NULL) return KTLS_ERR_NOMEM;
    rc = ktls_crt_parse_file(&id->cert, cert);
    if (rc > 0) rc = KTLS_ERR_INPUT;
    if (rc == 0) rc = ktls_pk_parse_keyfile(&id->key, key, (password != NULL && password[0] != 0) ? password : NULL);
    if (rc == 0 && mbedtls_pk_check_pair(&id->cert.pk, &id->key) != 0) rc = KTLS_ERR_KEY_MISMATCH;
    if (rc == 0) rc = ktls_config_add_identity(c, id);
    if (rc != 0) ktls_identity_free(id);
    return rc;
}

int32_t ktls_config_identity_files(ktls_config *c, const char *cert, const char *key, const char *password)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_identity_files_locked(c, cert, key, password));
}

/* Both steps, from bytes, under one hold of the lock. A failure leaves no half-loaded identity behind. */
static int32_t ktls_config_identity_pem_locked(ktls_config *c, const uint8_t *cert, size_t cert_len,
                                               const uint8_t *key, size_t key_len, const uint8_t *password,
                                               size_t password_len)
{
    int rc = ktls_config_certificate_chain_locked(c, cert, cert_len);
    if (rc != 0) return rc;
    rc = ktls_config_private_key_locked(c, key, key_len, password, password_len);
    if (rc != 0) { ktls_identity_free(c->pending); c->pending = NULL; }
    return rc;
}

int32_t ktls_config_identity_pem(ktls_config *c, const uint8_t *cert, size_t cert_len,
                                 const uint8_t *key, size_t key_len, const uint8_t *password, size_t password_len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_identity_pem_locked(c, cert, cert_len, key, key_len,
                                                                             password, password_len));
}

static int32_t ktls_config_alpn_locked(ktls_config *c, const uint8_t *protocol, size_t len)
{
    if (len == 0 || len > 255 || c->alpn_count >= KTLS_MAX_ALPN) return KTLS_ERR_INPUT;
    char *name = malloc(len + 1);
    if (name == NULL) return KTLS_ERR_NOMEM;
    memcpy(name, protocol, len);
    name[len] = 0;
    c->alpn[c->alpn_count++] = name;
    c->alpn[c->alpn_count] = NULL;
    return mbedtls_ssl_conf_alpn_protocols(&c->conf, (const char *const *)c->alpn);
}

int32_t ktls_config_alpn(ktls_config *c, const uint8_t *protocol, size_t len)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_alpn_locked(c, protocol, len));
}

static int32_t ktls_config_versions_locked(ktls_config *c, int32_t min, int32_t max)
{
    if (min < 0x0303 || max > 0x0304 || min > max) return KTLS_ERR_INPUT;
    mbedtls_ssl_conf_min_tls_version(&c->conf, (mbedtls_ssl_protocol_version)min);
    mbedtls_ssl_conf_max_tls_version(&c->conf, (mbedtls_ssl_protocol_version)max);
    return 0;
}

int32_t ktls_config_versions(ktls_config *c, int32_t min, int32_t max)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_versions_locked(c, min, max));
}

int32_t ktls_config_cn_fallback(ktls_config *c, int32_t on)
{
    int32_t rc = ktls_change_begin(c);
    if (rc != 0) return rc;
    c->cn_fallback = on != 0;
    return ktls_change_end(c, 0);
}

/* Session resumption, TLS 1.3 only.

   A server issues tickets sealed under random AES-256-GCM keys that live only in memory, and accepts one for
   `seconds` after it issued it. ssl_ticket.c replaces the key every `seconds` and keeps the one before for another
   period, so a ticket stays readable for its whole lifetime. A server that issues tickets asks for no client
   certificate: Mbed TLS's TLS 1.3 ticket holds no peer certificate, so a resumed session would not know its client.

   A client advertises psk_dhe_ke from here on, keeps the tickets a server sends (ktls_keep_ticket), and offers none
   older than `seconds`, whatever lifetime the server gave it.

   RFC 8446 (section 4.6.1) caps a ticket's lifetime at seven days, and Mbed TLS refuses to send a longer one. A second
   call replaces the first; setting the ticket context up again would leak its keys, so it is freed first. */
static int32_t ktls_config_session_tickets_locked(ktls_config *c, int64_t seconds)
{
    if (seconds < 1 || seconds > MBEDTLS_SSL_TLS1_3_MAX_ALLOWED_TICKET_LIFETIME) return KTLS_ERR_INPUT;
    if (!c->server) {
        c->ticket_lifetime = (uint32_t)seconds;
        mbedtls_ssl_conf_tls13_key_exchange_modes(&c->conf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ALL);
        return 0;
    }
    if (c->verify != 0) return KTLS_ERR_INPUT;
    mbedtls_ssl_conf_session_tickets_cb(&c->conf, NULL, NULL, NULL);
    c->ticket_lifetime = 0;
    mbedtls_ssl_ticket_free(&c->tickets);
    mbedtls_ssl_ticket_init(&c->tickets);
    int rc = mbedtls_ssl_ticket_setup(&c->tickets, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256, (uint32_t)seconds);
    if (rc != 0) return rc;
    c->ticket_lifetime = (uint32_t)seconds;
    mbedtls_ssl_conf_session_tickets_cb(&c->conf, ktls_issue_ticket, ktls_accept_ticket, &c->tickets);
    return 0;
}

int32_t ktls_config_session_tickets(ktls_config *c, int64_t seconds)
{
    int32_t rc = ktls_change_begin(c);
    return rc != 0 ? rc : ktls_change_end(c, ktls_config_session_tickets_locked(c, seconds));
}

/* 0 also when the lock cannot be taken: a count, not a verdict. */
int32_t ktls_config_trust_count(ktls_config *c)
{
    if (ktls_lock(c) != 0) return 0;
    int32_t n = 0;
    if (c->trust_loaded) {
        for (const mbedtls_x509_crt *crt = &c->trust; crt != NULL && crt->raw.len > 0; crt = crt->next) n++;
    }
    ktls_unlock(c);
    return n;
}

/* ---- session -------------------------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t start;   /* first unread byte */
    size_t end;     /* one past the last byte */
    size_t cap;
} ktls_buffer;

struct ktls_session {
    mbedtls_ssl_context ssl;
    ktls_config *config;
    ktls_buffer in;    /* ciphertext from the peer, not yet read by the engine */
    ktls_buffer out;   /* ciphertext for the peer, not yet taken by the caller */
    int32_t eof;       /* the transport ended: once `in` is empty, the engine sees end of stream */
    int32_t cert_requested;   /* a client: the server sent a CertificateRequest */
    char *sni;                /* a server: the name the client sent as SNI, NULL if none */
    ktls_buffer keylog;       /* NSS key-log lines not yet taken (ktls_session_keylog) */
    unsigned char ip[16];     /* a client given an IP literal as its server name: the address, 4 or 16 bytes */
    size_t ip_len;            /* 0 when the server name is not an IP literal */
    char *name;               /* a client: its server name (ktls_server_name), "" for none; what its tickets are bound to */
    ktls_ticket *ticket;      /* a client: the latest ticket the server sent, until it is taken */
    int32_t resumed;          /* the handshake resumed a session */
};

/* What a client keeps to resume: Mbed TLS's session (the ticket, the resumption secret, the server's certificate),
   the configuration it was made through, and the server name it was made for. */
struct ktls_ticket {
    mbedtls_ssl_session session;
    uint64_t config_id;
    char *name;
};

/* The session this thread is running a handshake step for. Mbed TLS hands the ticket callbacks the ticket context, not
   the session, and ktls_accept_ticket needs the handshake's version. It reads a ClientHello only inside
   ktls_handshake, since renegotiation is compiled out. */
static _Thread_local ktls_session *ktls_stepping;

/* Whether the certificate carries `ip` (4 or 16 bytes) as an iPAddress subject alternative name. Only an IP SAN
   counts, as in OpenSSL's X509_check_ip and Go's crypto/x509: neither a DNS SAN nor the common name names an
   address. */
static int ktls_san_has_ip(const mbedtls_x509_crt *crt, const unsigned char *ip, size_t ip_len)
{
    if (!(crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME)) return 0;
    for (const mbedtls_x509_sequence *cur = &crt->subject_alt_names; cur != NULL; cur = cur->next) {
        unsigned char type = (unsigned char)cur->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
        if (type == MBEDTLS_X509_SAN_IP_ADDRESS && cur->buf.len == ip_len && memcmp(cur->buf.p, ip, ip_len) == 0) return 1;
    }
    return 0;
}

static int ktls_ascii_equal(const unsigned char *a, const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (unsigned char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (unsigned char)(y + 32);
        if (x != y) return 0;
    }
    return 1;
}

/* How well one certificate name covers `host`: 2 exactly, 1 through a "*." wildcard, 0 not at all. DNS names compare
   ASCII case-insensitively. A wildcard stands for exactly one whole left-most label (RFC 6125 section 6.4.3), and needs
   two labels after it: "*.com" would cover every name under a top-level domain, and covers none. */
static int ktls_name_covers(const unsigned char *name, size_t name_len, const unsigned char *host, size_t host_len)
{
    if (name_len == host_len && ktls_ascii_equal(name, host, host_len)) return 2;
    if (name_len > 2 && name[0] == '*' && name[1] == '.') {
        const unsigned char *parent = memchr(name + 2, '.', name_len - 2);
        if (parent == NULL || parent == name + 2 || parent == name + name_len - 1) return 0;
        const unsigned char *dot = memchr(host, '.', host_len);
        if (dot != NULL && dot != host) {
            size_t rest = host_len - (size_t)(dot - host);
            if (rest == name_len - 1 && ktls_ascii_equal(name + 1, dot, rest)) return 1;
        }
    }
    return 0;
}

/* The best any of a certificate's names does for `host`, the one rule a client checks a server by and a server chooses
   an identity by. The names are its subjectAltName dNSNames. Its subject commonNames are read only with
   `cn_fallback`, and only when it has no subjectAltName extension at all (RFC 6125 section 6.4.4). Mbed TLS's own check
   always falls back, and refuses a name with an underscore, so ktls does not use its answer. */
static int ktls_cert_covers(const mbedtls_x509_crt *crt, int cn_fallback, const unsigned char *host, size_t host_len)
{
    int best = 0;
    if (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
        for (const mbedtls_x509_sequence *san = &crt->subject_alt_names; san != NULL && san->buf.p != NULL; san = san->next) {
            if ((san->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK) != MBEDTLS_X509_SAN_DNS_NAME) continue;
            int m = ktls_name_covers(san->buf.p, san->buf.len, host, host_len);
            if (m > best) best = m;
        }
        return best;
    }
    if (!cn_fallback) return 0;
    for (const mbedtls_x509_name *n = &crt->subject; n != NULL; n = n->next) {
        if (n->oid.p == NULL || MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &n->oid) != 0) continue;
        int m = ktls_name_covers(n->val.p, n->val.len, host, host_len);
        if (m > best) best = m;
    }
    return best;
}

/* Every client session's verify callback. It decides whether the leaf names the server, under full verification alone,
   and replaces Mbed TLS's answer to that: Mbed TLS gives one when it has a name to send as SNI. An IP literal is
   compared with the leaf's IP SANs, a host name as ktls_cert_covers says. The configuration's callback then adds what
   it finds in every certificate. */
static int ktls_verify_session_cb(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    const ktls_session *s = ctx;
    if (depth == 0) {
        *flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_CN_MISMATCH;
        if (s->config->verify == 2) {
            int named = s->ip_len > 0 ? ktls_san_has_ip(crt, s->ip, s->ip_len)
                                      : ktls_cert_covers(crt, s->config->cn_fallback, (const unsigned char *)s->name, strlen(s->name));
            if (!named) *flags |= (uint32_t)MBEDTLS_X509_BADCERT_CN_MISMATCH;
        }
    }
    return ktls_verify_cb(s->config, crt, depth, flags);
}

/* A server's certificate callback, which Mbed TLS calls once it has read the ClientHello's extensions and before it chooses
   a TLS 1.2 suite. A TLS 1.2 client that names no signature algorithm would get a SHA-1 signature: Mbed TLS puts RSA and
   ECDSA with SHA-1 in its place, as RFC 5246 says, without asking the configuration. RFC 9155 forbids that. So what the
   configuration does not allow is dropped here, and with nothing left the handshake ends (SECURITY_AUDIT.md S-19). The
   algorithms a client does name have been through the same check already. TLS 1.3 requires the extension. */
static int ktls_sig_algs_seen(mbedtls_ssl_context *ssl)
{
    if (ssl->tls_version != MBEDTLS_SSL_VERSION_TLS1_2) return 0;
    uint16_t *algs = ssl->handshake->received_sig_algs;
    size_t kept = 0;
    for (size_t i = 0; algs[i] != MBEDTLS_TLS_SIG_NONE; i++) {
        if (mbedtls_ssl_sig_alg_is_offered(ssl, algs[i])) algs[kept++] = algs[i];
    }
    algs[kept] = MBEDTLS_TLS_SIG_NONE;
    if (kept > 0) return 0;
    int rc = mbedtls_ssl_send_alert_message(ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE);
    return rc != 0 ? rc : MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
}

/* A server records the name the client asked for, then chooses what to serve for it: every identity whose
   certificate covers the name at the best level any does, an exact name beating a wildcard. Mbed TLS then picks
   among those by the client's signature algorithms, so an RSA and an ECDSA certificate for one name both work.
   A name no identity covers, like no SNI at all, leaves the default: the first identity. The configuration is
   frozen while sessions use it, so its identities are read here without a lock. */
static int ktls_sni_seen(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *name, size_t len)
{
    (void)ctx;
    ktls_session *s = mbedtls_ssl_get_user_data_p(ssl);
    if (s == NULL) return 0;
    if (s->sni == NULL) {
        s->sni = malloc(len + 1);
        if (s->sni == NULL) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        memcpy(s->sni, name, len);
        s->sni[len] = 0;
    }
    const ktls_identity *first = s->config->identities;
    if (first == NULL || first->next == NULL) return 0;   /* one identity: nothing to choose */
    if (len > 0 && name[len - 1] == '.') len--;          /* a fully qualified name's trailing dot */
    int best = 0;
    for (const ktls_identity *id = first; id != NULL; id = id->next) {
        int m = ktls_cert_covers(&id->cert, s->config->cn_fallback, name, len);
        if (m > best) best = m;
    }
    /* A second ClientHello (after a HelloRetryRequest) chooses again, from an empty list. */
    int rc = mbedtls_ssl_set_hs_own_cert(ssl, NULL, NULL);
    for (ktls_identity *id = s->config->identities; rc == 0 && best > 0 && id != NULL; id = id->next) {
        if (ktls_cert_covers(&id->cert, s->config->cn_fallback, name, len) != best) continue;
        rc = mbedtls_ssl_set_hs_own_cert(ssl, &id->cert, &id->key);
    }
    return rc;
}

/* A server seals a ticket only for a TLS 1.3 session. TLS 1.2 resumption is not offered yet. A TLS 1.2 server whose
   ticket callback declines sends an empty ticket, as RFC 5077 allows. */
static int ktls_issue_ticket(void *p, const mbedtls_ssl_session *session, unsigned char *start, const unsigned char *end,
                             size_t *tlen, uint32_t *lifetime)
{
    if (session->tls_version != MBEDTLS_SSL_VERSION_TLS1_3) return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    return mbedtls_ssl_ticket_write(p, session, start, end, tlen, lifetime);
}

/* And it opens one only in a TLS 1.3 handshake, for a TLS 1.3 session: no ticket is accepted in a TLS 1.2 handshake.
   A ticket it declines is not an error; the handshake goes on without resuming. */
static int ktls_accept_ticket(void *p, mbedtls_ssl_session *session, unsigned char *buf, size_t len)
{
    const ktls_session *s = ktls_stepping;
    if (s == NULL || s->ssl.tls_version != MBEDTLS_SSL_VERSION_TLS1_3) return MBEDTLS_ERR_SSL_INVALID_MAC;
    int rc = mbedtls_ssl_ticket_parse(p, session, buf, len);
    if (rc == 0 && session->tls_version != MBEDTLS_SSL_VERSION_TLS1_3) rc = MBEDTLS_ERR_SSL_INVALID_MAC;
    return rc;
}

/* The block is wiped before it is freed: the key-log buffer holds secrets (SECURITY_AUDIT.md S-1). */
static void ktls_buffer_free(ktls_buffer *b)
{
    if (b->data != NULL) { mbedtls_platform_zeroize(b->data, b->cap); free(b->data); }
    b->data = NULL;
    b->start = b->end = b->cap = 0;
}

/* `in` and `out` hold a block only while they hold bytes, so a session at rest has neither. This one is not wiped: what it
   held crosses the wire as it is. */
static void ktls_buffer_settle(ktls_buffer *b)
{
    if (b->start != b->end) return;
    free(b->data);
    b->data = NULL;
    b->start = b->end = b->cap = 0;
}

/* Make room for len bytes after the end, or answer -1 with the buffer as it was: no memory, or a size that does not fit
   (S-2). A first block is as large as it has to be, which for one record is the record. After that it at least doubles, so a
   flight of many is not copied once for each. It grows into a new block rather than by realloc, which would free the old
   one with its bytes still in it. */
static int ktls_buffer_reserve(ktls_buffer *b, size_t len)
{
    if (len <= b->cap - b->end) return 0;
    size_t held = b->end - b->start;
    if (len > SIZE_MAX - held) return -1;
    if (held + len <= b->cap) {   /* what has been read makes the room */
        memmove(b->data, b->data + b->start, held);
    } else {
        size_t cap = held + len;
        if (b->cap <= SIZE_MAX / 2 && cap < 2 * b->cap) cap = 2 * b->cap;
        uint8_t *grown = malloc(cap);
        if (grown == NULL) return -1;
        if (held > 0) memcpy(grown, b->data + b->start, held);
        ktls_buffer_free(b);
        b->data = grown;
        b->cap = cap;
    }
    b->start = 0;
    b->end = held;
    return 0;
}

static int ktls_buffer_append(ktls_buffer *b, const uint8_t *src, size_t len)
{
    if (len == 0) return 0;
    if (ktls_buffer_reserve(b, len) != 0) return -1;
    memcpy(b->data + b->end, src, len);
    b->end += len;
    return 0;
}

static int ktls_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    ktls_session *s = ctx;
    if (ktls_buffer_append(&s->out, buf, len) != 0) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    return (int)len;
}

static int ktls_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    ktls_session *s = ctx;
    size_t avail = s->in.end - s->in.start;
    if (avail == 0) return s->eof ? 0 : MBEDTLS_ERR_SSL_WANT_READ;
    size_t n = avail < len ? avail : len;
    memcpy(buf, s->in.data + s->in.start, n);
    s->in.start += n;
    ktls_buffer_settle(&s->in);
    return (int)n;
}

/* Whether a session may be made from the configuration, read under its lock. */
static int32_t ktls_session_may_start(const ktls_config *c, int has_name)
{
    if (c->server && c->identities == NULL) return KTLS_ERR_INPUT;
    /* Verifying needs something to verify against; a server that only asks for a certificate (3) does not. */
    if ((c->verify == 1 || c->verify == 2) && !c->trust_loaded) return KTLS_ERR_NOTRUST;
    /* Only full verification needs a name to compare; chain-only and none may go without one (and without SNI). */
    if (!c->server && c->verify == 2 && !has_name) return KTLS_ERR_INPUT;
    return 0;
}

/* A copy of the server name a client was given, "" for none, without the dot that ends its absolute form: "localhost."
   names the host "localhost" does, and RFC 6066 (section 3) sends it without. A name that is then empty, or still ends
   in a dot, has an empty label and is refused. SNI, the name check, the test for an IP literal and a ticket's binding
   all read this copy, so they agree. */
static int32_t ktls_server_name(const char *given, char **out)
{
    size_t n = given != NULL ? strlen(given) : 0;
    if (n > 0 && given[n - 1] == '.') {
        n--;
        if (n == 0 || given[n - 1] == '.') return KTLS_ERR_INPUT;
    }
    char *name = malloc(n + 1);
    if (name == NULL) return KTLS_ERR_NOMEM;
    if (n > 0) memcpy(name, given, n);
    name[n] = 0;
    *out = name;
    return 0;
}

ktls_session *ktls_session_new(ktls_config *c, const char *server_name, int32_t *err)
{
    *err = 0;
    ktls_session *s = calloc(1, sizeof *s);
    if (s == NULL) { *err = KTLS_ERR_NOMEM; return NULL; }
    if (!c->server && (*err = ktls_server_name(server_name, &s->name)) != 0) { free(s); return NULL; }
    int has_name = s->name != NULL && s->name[0] != 0;
    /* The checks and the freeze are one step under the lock, so no setter changes the configuration between them,
       or after: from here on it is read without the lock. */
    int32_t rc = ktls_lock(c);
    if (rc == 0) {
        rc = ktls_session_may_start(c, has_name);
        if (rc == 0 && !c->frozen) rc = ktls_config_settle_versions(c);
        if (rc == 0) c->frozen = 1;
        ktls_unlock(c);
    }
    if (rc != 0) { *err = rc; free(s->name); free(s); return NULL; }
    ktls_config_retain(c);
    s->config = c;
    mbedtls_ssl_init(&s->ssl);
    rc = mbedtls_ssl_setup(&s->ssl, &c->conf);
    mbedtls_ssl_set_user_data_p(&s->ssl, s);
    /* A client sends its name as SNI. With no name it sends none, which Mbed TLS 4 wants said explicitly. An IP literal
       is never sent (RFC 6066, section 3), so Mbed TLS is given no name for one. Whether the certificate names the
       server is ktls's to decide, in the session's own verify callback. */
    if (rc == 0 && !c->server) {
        if (has_name) s->ip_len = mbedtls_x509_crt_parse_cn_inet_pton(s->name, s->ip);
        rc = mbedtls_ssl_set_hostname(&s->ssl, has_name && s->ip_len == 0 ? s->name : NULL);
        mbedtls_ssl_set_verify(&s->ssl, ktls_verify_session_cb, s);
    }
    if (rc != 0) { *err = rc; ktls_session_free(s); return NULL; }
    mbedtls_ssl_set_bio(&s->ssl, s, ktls_bio_send, ktls_bio_recv, NULL);
    return s;
}

void ktls_session_free(ktls_session *s)
{
    if (s == NULL) return;
    mbedtls_ssl_free(&s->ssl);
    ktls_buffer_free(&s->in);
    ktls_buffer_free(&s->out);
    ktls_buffer_free(&s->keylog);
    ktls_config_release(s->config);
    free(s->sni);
    free(s->name);
    ktls_ticket_free(s->ticket);
    free(s);
}

uint8_t *ktls_in_room(ktls_session *s, size_t n)
{
    return n > 0 && ktls_buffer_reserve(&s->in, n) == 0 ? s->in.data + s->in.end : NULL;
}

int32_t ktls_in_added(ktls_session *s, size_t n)
{
    int fits = n <= s->in.cap - s->in.end;
    if (fits) s->in.end += n;
    ktls_buffer_settle(&s->in);
    return fits ? 0 : KTLS_ERR_INPUT;
}

void ktls_feed_eof(ktls_session *s) { s->eof = 1; }

size_t ktls_out_pending(const ktls_session *s) { return s->out.end - s->out.start; }

const uint8_t *ktls_out_data(const ktls_session *s) { return s->out.data != NULL ? s->out.data + s->out.start : NULL; }

void ktls_out_consume(ktls_session *s, size_t n)
{
    size_t pending = s->out.end - s->out.start;
    s->out.start += n < pending ? n : pending;
    ktls_buffer_settle(&s->out);
}

size_t ktls_staging(const ktls_session *s) { return s->in.cap + s->out.cap + s->keylog.cap; }

/* Whether the handshake so far resumes a session: under TLS 1.3 a PSK key exchange (any, so that a pure-PSK one could
   not pass for a full handshake), under TLS 1.2 Mbed TLS's resume flag, which a client clears when the server does
   not resume. */
static int32_t ktls_resuming(ktls_session *s)
{
    if (s->ssl.tls_version == MBEDTLS_SSL_VERSION_TLS1_3) return mbedtls_ssl_tls13_key_exchange_mode_with_psk(&s->ssl) != 0;
    return s->ssl.handshake->resume != 0;
}

/* Before a TLS 1.2 client signs its CertificateVerify: 0 when its configuration allows the algorithm. Mbed TLS takes the
   suite's hash and the key's kind without asking (SECURITY_AUDIT.md S-20), so this works out the same two. */
static int ktls_may_sign(ktls_session *s)
{
    mbedtls_ssl_context *ssl = &s->ssl;
    if (s->config->server || ssl->state != MBEDTLS_SSL_CERTIFICATE_VERIFY || ssl->tls_version != MBEDTLS_SSL_VERSION_TLS1_2) return 0;
    if (ssl->handshake == NULL || !ssl->handshake->client_auth || mbedtls_ssl_own_cert(ssl) == NULL) return 0;   /* it signs nothing */
    int hash = ssl->handshake->ciphersuite_info->mac == MBEDTLS_MD_SHA384 ? MBEDTLS_SSL_HASH_SHA384 : MBEDTLS_SSL_HASH_SHA256;
    int kind = mbedtls_ssl_sig_from_pk(mbedtls_ssl_own_key(ssl));
    if (mbedtls_ssl_sig_alg_is_offered(ssl, (uint16_t)MBEDTLS_SSL_TLS12_SIG_AND_HASH_ALG(kind, hash))) return 0;
    int rc = mbedtls_ssl_send_alert_message(ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE);
    return rc != 0 ? rc : KTLS_ERR_SIG_ALG;
}

/* How many bytes of early data a server skips, as they come in records. Tickets for early data usually allow 14 or 16 KB, and
   each record adds 17 bytes to that. A peer that sends more is refused, so it cannot keep a handshake busy for ever. */
#define KTLS_EARLY_DATA_SKIPPED 65536

/* A client that announced early data may have sent it. Mbed TLS skips the records, up to the size that the resumed session
   allows. That is 0 when the server did not take the client's ticket, which is when there is something to skip, and 0 in every
   ticket of ktls's own (upstream #11039). So the size is set here, after the step that read the ClientHello and before the next
   one reads on. Once there is nothing more to skip it is 0 again, and so it is in the ticket that the server then sends. */
static void ktls_skip_early_data(ktls_session *s)
{
    if (s->ssl.session_negotiate == NULL) return;
    int skipping = s->ssl.discard_early_data_record != MBEDTLS_SSL_EARLY_DATA_NO_DISCARD;
    s->ssl.session_negotiate->max_early_data_size = skipping ? KTLS_EARLY_DATA_SKIPPED : 0;
}

/* mbedtls_ssl_handshake is a loop over mbedtls_ssl_handshake_step; it is run here a step at a time, so that
   between steps a client can note a CertificateRequest, and either side whether the handshake resumed, both of which
   Mbed TLS keeps only in its handshake state and may free when the handshake ends. A TLS 1.3 server's
   NewSessionTicket comes after the step Mbed TLS counts as the end, so a server finishes with mbedtls_ssl_handshake,
   which sends it and answers at once when there is nothing left to do. */
int32_t ktls_handshake(ktls_session *s)
{
    int rc = 0;
    ktls_stepping = s;
    while (!mbedtls_ssl_is_handshake_over(&s->ssl)) {
        rc = ktls_may_sign(s);
        if (rc == 0) rc = mbedtls_ssl_handshake_step(&s->ssl);
        if (s->ssl.handshake != NULL) {
            if (!s->config->server && s->ssl.handshake->client_auth) s->cert_requested = 1;
            s->resumed = ktls_resuming(s);
        }
        if (s->config->server) ktls_skip_early_data(s);
        if (rc != 0) break;
    }
    if (rc == 0 && s->config->server) rc = mbedtls_ssl_handshake(&s->ssl);
    ktls_stepping = NULL;
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return KTLS_WANT_READ;
    return rc;
}

/* A client that opted in keeps the ticket a server just sent, bound to this configuration and server name. Its
   lifetime is cut to the configuration's, so Mbed TLS will not offer it once that has passed. The latest replaces
   any earlier one; RFC 8446 (appendix C.4) has a client use a ticket once anyway. Failing to keep one costs a full
   handshake later, never this connection. */
static void ktls_keep_ticket(ktls_session *s)
{
    if (s->config->server || s->config->ticket_lifetime == 0) return;
    ktls_ticket *t = calloc(1, sizeof *t);
    if (t == NULL) return;
    mbedtls_ssl_session_init(&t->session);
    size_t n = strlen(s->name);
    t->name = malloc(n + 1);
    if (t->name == NULL || mbedtls_ssl_get_session(&s->ssl, &t->session) != 0) { ktls_ticket_free(t); return; }
    memcpy(t->name, s->name, n + 1);
    if (t->session.ticket_lifetime > s->config->ticket_lifetime) t->session.ticket_lifetime = s->config->ticket_lifetime;
    t->config_id = s->config->id;
    ktls_ticket_free(s->ticket);
    s->ticket = t;
}

int32_t ktls_cert_requested(const ktls_session *s) { return s->cert_requested; }

/* NSS key-log lines (the SSLKEYLOGFILE format Wireshark reads): "LABEL <client random> <secret>", both in lower-case
   hex. TLS 1.2 gives one CLIENT_RANDOM line with the master secret; TLS 1.3 its traffic secrets. Mbed TLS exports no
   1.3 EXPORTER_SECRET, which OpenSSL also logs. */
static void ktls_export_key(void *ctx, mbedtls_ssl_key_export_type type, const unsigned char *secret, size_t secret_len,
                            const unsigned char client_random[32], const unsigned char server_random[32],
                            mbedtls_tls_prf_types prf)
{
    (void)server_random; (void)prf;
    ktls_session *s = ctx;
    const char *label = NULL;
    switch (type) {
        case MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET: label = "CLIENT_RANDOM"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_EARLY_SECRET: label = "CLIENT_EARLY_TRAFFIC_SECRET"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_EARLY_EXPORTER_SECRET: label = "EARLY_EXPORTER_SECRET"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_HANDSHAKE_TRAFFIC_SECRET: label = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_HANDSHAKE_TRAFFIC_SECRET: label = "SERVER_HANDSHAKE_TRAFFIC_SECRET"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_APPLICATION_TRAFFIC_SECRET: label = "CLIENT_TRAFFIC_SECRET_0"; break;
        case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_APPLICATION_TRAFFIC_SECRET: label = "SERVER_TRAFFIC_SECRET_0"; break;
        default: return;
    }
    static const char digits[] = "0123456789abcdef";
    char line[64 + 1 + 64 + 1 + 2 * 128 + 2];
    size_t n = strlen(label);
    if (secret_len > 128) return;
    memcpy(line, label, n);
    line[n++] = ' ';
    for (size_t i = 0; i < 32; i++) { line[n++] = digits[client_random[i] >> 4]; line[n++] = digits[client_random[i] & 15]; }
    line[n++] = ' ';
    for (size_t i = 0; i < secret_len; i++) { line[n++] = digits[secret[i] >> 4]; line[n++] = digits[secret[i] & 15]; }
    line[n++] = '\n';
    ktls_buffer_append(&s->keylog, (const uint8_t *)line, n);
    mbedtls_platform_zeroize(line, sizeof line);
}

int32_t ktls_session_keylog(ktls_session *s)
{
    mbedtls_ssl_set_export_keys_cb(&s->ssl, ktls_export_key, s);
    return 0;
}

size_t ktls_keylog_pending(const ktls_session *s) { return s->keylog.end - s->keylog.start; }

/* Up to cap bytes of key-log text, taken: what is copied out is wiped from the session, and once all of it is, so is the
   block that held it. */
size_t ktls_keylog_take(ktls_session *s, uint8_t *buf, size_t cap)
{
    size_t n = s->keylog.end - s->keylog.start;
    if (n > cap) n = cap;
    if (n > 0) {
        memcpy(buf, s->keylog.data + s->keylog.start, n);
        mbedtls_platform_zeroize(s->keylog.data + s->keylog.start, n);
        s->keylog.start += n;
        if (s->keylog.start == s->keylog.end) ktls_buffer_free(&s->keylog);
    }
    return n;
}

/* Received bytes not yet handed to the caller: plaintext Mbed TLS has decrypted, and ciphertext fed but not yet
   taken. A caller about to wait for the transport must read these first. */
size_t ktls_in_pending(const ktls_session *s) { return (s->in.end - s->in.start) + mbedtls_ssl_get_bytes_avail(&s->ssl); }

int32_t ktls_key_bits(const ktls_session *s)
{
    if (!mbedtls_ssl_is_handshake_over((mbedtls_ssl_context *)&s->ssl)) return 0;
    const mbedtls_ssl_ciphersuite_t *info = mbedtls_ssl_ciphersuite_from_id(mbedtls_ssl_get_ciphersuite_id_from_ssl(&s->ssl));
    return info == NULL ? 0 : (int32_t)mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(info);
}

size_t ktls_sni(const ktls_session *s, uint8_t *buf, size_t cap)
{
    return s->sni == NULL ? 0 : ktls_copy_out(s->sni, strlen(s->sni), buf, cap);
}

/* A TLS 1.3 client's read meets the server's NewSessionTicket. Mbed TLS reads that record, holds it, and answers
   WANT_READ before looking at it; the next call into Mbed TLS processes it and answers RECEIVED_NEW_SESSION_TICKET.
   Neither needs the transport, and what the server sent after the ticket may be fed already. So on WANT_READ the
   read goes round again while that makes progress (a record held, or fed bytes the engine has not taken), rather than
   sending the caller to wait on a transport that may have nothing more to give. */
int32_t ktls_read(ktls_session *s, uint8_t *buf, size_t cap)
{
    if (cap > 0x7fffffff) cap = 0x7fffffff;
    size_t mark = SIZE_MAX;   /* fed bytes left the last time round on WANT_READ */
    for (;;) {
        int rc = mbedtls_ssl_read(&s->ssl, buf, cap);
        if (rc > 0) return rc;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            size_t fed = s->in.end - s->in.start;
            if ((mbedtls_ssl_check_pending(&s->ssl) || fed > 0) && fed < mark) { mark = fed; continue; }
            return KTLS_WANT_READ;
        }
        if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return KTLS_CLOSED;
        if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) { ktls_keep_ticket(s); mark = SIZE_MAX; continue; }
        /* mbedtls_ssl_read answers 0 when the transport ended WITHOUT a close_notify (its documented
           contract), and CONN_EOF when that happens mid-record. Both are truncations. */
        if (rc == 0 || rc == MBEDTLS_ERR_SSL_CONN_EOF) return KTLS_TRUNCATED;
        return rc;
    }
}

/* A ticket a read left held is processed by the next call into Mbed TLS, which may be a write: keep it, and write
   again. */
int32_t ktls_write(ktls_session *s, const uint8_t *buf, size_t len)
{
    if (len > 0x7fffffff) len = 0x7fffffff;
    int rc = mbedtls_ssl_write(&s->ssl, buf, len);
    while (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
        ktls_keep_ticket(s);
        rc = mbedtls_ssl_write(&s->ssl, buf, len);
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return KTLS_WANT_READ;
    return rc;
}

int32_t ktls_close_notify(ktls_session *s)
{
    int rc = mbedtls_ssl_close_notify(&s->ssl);
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return KTLS_WANT_READ;
    return rc;
}

/* ---- resumption ----------------------------------------------------------------------------------------- */

ktls_ticket *ktls_ticket_take(ktls_session *s)
{
    ktls_ticket *t = s->ticket;
    s->ticket = NULL;
    return t;
}

void ktls_ticket_free(ktls_ticket *t)
{
    if (t == NULL) return;
    mbedtls_ssl_session_free(&t->session);   /* wipes the resumption secret */
    free(t->name);
    mbedtls_platform_zeroize(t, sizeof *t);
    free(t);
}

/* Mbed TLS compares a ticket's host name with the session's, but it fails the handshake on a mismatch, and it takes two
   sessions given no name (an IP literal, or none at all) as a match. So the binding is checked here, before the ticket
   is offered. The configuration is frozen once a session is made from it, so the same configuration means the same
   trust, verification, versions and key-exchange modes; the name compares byte for byte, as Mbed TLS's does. */
int32_t ktls_session_resume_with(ktls_session *s, const ktls_ticket *t)
{
    if (s->config->server || t == NULL) return KTLS_ERR_INPUT;
    if (s->ssl.state != MBEDTLS_SSL_HELLO_REQUEST || s->ssl.handshake == NULL || s->ssl.handshake->resume) return KTLS_ERR_INPUT;
    if (t->config_id != s->config->id || strcmp(t->name, s->name) != 0) return KTLS_ERR_INPUT;
    if (t->session.tls_version != MBEDTLS_SSL_VERSION_TLS1_3) return KTLS_ERR_INPUT;
    return mbedtls_ssl_set_session(&s->ssl, &t->session);
}

int32_t ktls_resumed(const ktls_session *s) { return s->resumed; }

/* ---- after the handshake -------------------------------------------------------------------------------- */

uint32_t ktls_verify_flags(const ktls_session *s) { return mbedtls_ssl_get_verify_result(&s->ssl); }

/* Every verification flag Mbed TLS defines. ktls's own stay clear of these. */
#define KTLS_MBEDTLS_FLAGS                                                                                             \
    ((uint32_t)(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_REVOKED | MBEDTLS_X509_BADCERT_CN_MISMATCH |       \
                MBEDTLS_X509_BADCERT_NOT_TRUSTED | MBEDTLS_X509_BADCRL_NOT_TRUSTED | MBEDTLS_X509_BADCRL_EXPIRED |     \
                MBEDTLS_X509_BADCERT_MISSING | MBEDTLS_X509_BADCERT_SKIP_VERIFY | MBEDTLS_X509_BADCERT_OTHER |         \
                MBEDTLS_X509_BADCERT_FUTURE | MBEDTLS_X509_BADCRL_FUTURE | MBEDTLS_X509_BADCERT_KEY_USAGE |            \
                MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_NS_CERT_TYPE | MBEDTLS_X509_BADCERT_BAD_MD | \
                MBEDTLS_X509_BADCERT_BAD_PK | MBEDTLS_X509_BADCERT_BAD_KEY | MBEDTLS_X509_BADCRL_BAD_MD |              \
                MBEDTLS_X509_BADCRL_BAD_PK | MBEDTLS_X509_BADCRL_BAD_KEY))

/* One reason more in a list joined with "; ": as much of it as fits, and its whole length counted. */
static void ktls_add_reason(const char *reason, size_t n, uint8_t *buf, size_t cap, size_t *at)
{
    if (*at > 0) *at += ktls_copy_out("; ", 2, *at < cap ? buf + *at : NULL, *at < cap ? cap - *at : 0);
    *at += ktls_copy_out(reason, n, *at < cap ? buf + *at : NULL, *at < cap ? cap - *at : 0);
}

/* What one verification flag says, in `line` when it is Mbed TLS's to say. NULL for a flag nobody defines. A reason
   starts in lower case, so that a list of them reads inside a sentence ("certificate verify failed: the certificate
   validity has expired; ..."). One that opens with an acronym ("CRL ...") keeps it. */
static const char *ktls_reason(uint32_t flag, char *line, size_t size)
{
    switch (flag) {
        /* Mbed TLS says "the certificate Common Name (CN) does not match with the expected CN". */
        case MBEDTLS_X509_BADCERT_CN_MISMATCH: return "the server name is not among the certificate's names";
        case KTLS_BADCERT_NO_CRL:              return "no CRL from the certificate's issuer was loaded";
        case KTLS_BADCERT_NAME_CONSTRAINTS:    return "a CA certificate has name constraints, which are not supported yet";
        default: break;
    }
    if ((flag & KTLS_MBEDTLS_FLAGS) == 0) return NULL;
    int n = mbedtls_x509_crt_verify_info(line, size, "", flag);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '.')) line[--n] = 0;   /* some end in a full stop, and most do not */
    if (n <= 0) return NULL;
    if (line[0] >= 'A' && line[0] <= 'Z' && line[1] >= 'a' && line[1] <= 'z') line[0] = (char)(line[0] - 'A' + 'a');
    return line;
}

size_t ktls_verify_text(uint32_t flags, uint8_t *buf, size_t cap)
{
    /* Mbed TLS sets every bit when it cannot check the chain at all (mbedtls_x509_crt_verify). */
    static const char fatal[] = "the certificate chain could not be checked: it is too long, or the check itself failed";
    if (flags == 0xFFFFFFFFu) return ktls_copy_out(fatal, sizeof fatal - 1, buf, cap);
    char line[256];
    uint32_t unknown = 0;
    size_t at = 0;
    for (int bit = 0; bit < 32; bit++) {
        uint32_t flag = (uint32_t)1 << bit;
        if ((flags & flag) == 0) continue;
        const char *reason = ktls_reason(flag, line, sizeof line);
        if (reason == NULL) unknown |= flag;
        else ktls_add_reason(reason, strlen(reason), buf, cap, &at);
    }
    if (unknown != 0) {
        int n = snprintf(line, sizeof line, "a check without a name failed (flags 0x%08lx)", (unsigned long)unknown);
        if (n > 0) ktls_add_reason(line, (size_t)n, buf, cap, &at);
    }
    return at;
}

/* Words for the key, PEM and ASN.1 failures Mbed TLS 4's mbedtls_strerror has no text for (it prints "UNKNOWN ERROR CODE
   (3C00)"), and for the PSA status codes the key and certificate parsers now return. NULL when this table has
   nothing to say, so the caller falls back to mbedtls_strerror. */
static const char *ktls_known_text(int32_t code)
{
    if (code <= -0x1000) {
        int32_t high = -((-code) & 0xFF80);
        switch (high) {
            case MBEDTLS_ERR_PK_TYPE_MISMATCH:       return "the key is not of the type this operation needs";
            case MBEDTLS_ERR_PK_FILE_IO_ERROR:       return "the key file could not be read";
            case MBEDTLS_ERR_X509_FILE_IO_ERROR:     return "the certificate or CRL file could not be read";
            case MBEDTLS_ERR_PK_KEY_INVALID_VERSION: return "the key's format version is not supported";
            case MBEDTLS_ERR_PK_KEY_INVALID_FORMAT:  return "the data is not a private key in a format this library reads";
            case MBEDTLS_ERR_PK_UNKNOWN_PK_ALG:      return "the key's algorithm is not supported";
            case MBEDTLS_ERR_PK_PASSWORD_REQUIRED:   return "the private key is encrypted, and no password was given";
            case MBEDTLS_ERR_PK_PASSWORD_MISMATCH:   return "the password does not decrypt the private key";
            case MBEDTLS_ERR_PK_INVALID_PUBKEY:      return "the public key is invalid";
            case MBEDTLS_ERR_PK_INVALID_ALG:         return "the key's algorithm identifier is invalid";
            case MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE: return "the key's elliptic curve is not supported";
            case MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE: return "the key needs a feature this build of Mbed TLS leaves out";
            case MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT: return "no PEM header and footer were found";
            case MBEDTLS_ERR_PEM_INVALID_DATA:       return "the PEM data is malformed";
            case MBEDTLS_ERR_PEM_INVALID_ENC_IV:     return "the PEM encryption IV is invalid";
            case MBEDTLS_ERR_PEM_UNKNOWN_ENC_ALG:    return "the PEM is encrypted with a cipher this library does not have (DES is not supported)";
            case MBEDTLS_ERR_PEM_PASSWORD_REQUIRED:  return "the private key is encrypted, and no password was given";
            case MBEDTLS_ERR_PEM_PASSWORD_MISMATCH:  return "the password does not decrypt the private key";
            case MBEDTLS_ERR_PEM_FEATURE_UNAVAILABLE: return "the PEM needs a feature this build of Mbed TLS leaves out";
            default: return NULL;
        }
    }
    switch (code) {
        /* What a certificate, CRL or key that does not parse answers: Mbed TLS keeps the ASN.1 code alone. It uses
           UNEXPECTED_TAG for a critical extension it does not know, too, and those are the ones met in practice. */
        case MBEDTLS_ERR_ASN1_UNEXPECTED_TAG:  return "the data is malformed, or a certificate has a critical extension that is not supported (such as name constraints)";
        case MBEDTLS_ERR_ASN1_OUT_OF_DATA:     return "the data is malformed: it ends too early";
        case MBEDTLS_ERR_ASN1_INVALID_LENGTH:  return "the data is malformed: a length in it is invalid";
        case MBEDTLS_ERR_ASN1_LENGTH_MISMATCH: return "the data is malformed: a length in it does not match its contents";
        case MBEDTLS_ERR_ASN1_INVALID_DATA:    return "the data is malformed: a value in it is invalid";
        case PSA_ERROR_INVALID_ARGUMENT:     return "invalid input data";
        case PSA_ERROR_INSUFFICIENT_MEMORY:  return "out of memory";
        case PSA_ERROR_BUFFER_TOO_SMALL:     return "a buffer is too small";
        case PSA_ERROR_NOT_SUPPORTED:        return "not supported by this build of Mbed TLS";
        case PSA_ERROR_NOT_PERMITTED:        return "the key does not permit this operation";
        case PSA_ERROR_INVALID_SIGNATURE:    return "a signature does not verify";
        case PSA_ERROR_INVALID_PADDING:      return "invalid padding";
        case PSA_ERROR_INSUFFICIENT_ENTROPY: return "not enough entropy";
        case PSA_ERROR_CORRUPTION_DETECTED:  return "memory corruption detected";
        case PSA_ERROR_GENERIC_ERROR:        return "a cryptographic operation failed";
        default: return NULL;
    }
}

size_t ktls_error_text(int32_t code, uint8_t *buf, size_t cap)
{
    static const char nomem[] = "out of memory";
    static const char frozen[] = "the configuration is already in use by a session";
    static const char input[] = "invalid argument";
    static const char notrust[] = "no trust roots to verify the peer against";
    static const char truncated[] = "the connection ended without a TLS close_notify (truncated)";
    static const char mismatch[] = "the private key does not match the certificate";
    static const char store[] = "the system's certificate store could not be read, or holds no root trusted for server authentication";
    static const char noversion[] = "the cipher suites and signature algorithms allowed leave no allowed protocol version usable";
    static const char sigalg[] = "under TLS 1.2 this side's certificate would sign with an algorithm that signatureAlgorithms does not allow";
    static const char unknown[] = "an unknown error code";
    /* Every code ktls, Mbed TLS and PSA return fits in 16 bits. A wider one has no words, and both ktls_known_text and
       mbedtls_strerror negate the code, which INT32_MIN does not survive (SECURITY_AUDIT.md S-14). */
    if (code < -0xFFFF) return ktls_copy_out(unknown, sizeof unknown - 1, buf, cap);
    switch (code) {
        case KTLS_ERR_NOMEM:   return ktls_copy_out(nomem, sizeof nomem - 1, buf, cap);
        case KTLS_ERR_FROZEN:  return ktls_copy_out(frozen, sizeof frozen - 1, buf, cap);
        case KTLS_ERR_INPUT:   return ktls_copy_out(input, sizeof input - 1, buf, cap);
        case KTLS_ERR_NOTRUST: return ktls_copy_out(notrust, sizeof notrust - 1, buf, cap);
        case KTLS_TRUNCATED:   return ktls_copy_out(truncated, sizeof truncated - 1, buf, cap);
        case KTLS_ERR_KEY_MISMATCH: return ktls_copy_out(mismatch, sizeof mismatch - 1, buf, cap);
        case KTLS_ERR_SYSTEM_STORE: return ktls_copy_out(store, sizeof store - 1, buf, cap);
        case KTLS_ERR_NO_VERSION: return ktls_copy_out(noversion, sizeof noversion - 1, buf, cap);
        case KTLS_ERR_SIG_ALG: return ktls_copy_out(sigalg, sizeof sigalg - 1, buf, cap);
        default: break;
    }
    const char *known = ktls_known_text(code);
    if (known != NULL) return ktls_copy_out(known, strlen(known), buf, cap);
    char text[256];
    mbedtls_strerror(code, text, sizeof text);
    return ktls_copy_out(text, strlen(text), buf, cap);
}

int32_t ktls_fatal_alert(const ktls_session *s)
{
    int rc = mbedtls_ssl_get_fatal_alert(&s->ssl);
    return rc < 0 ? -1 : (int32_t)rc;
}

/* The alert's name as RFC 8446 §6 (and RFC 5246 for the ones TLS 1.3 retired) spells it. */
size_t ktls_alert_name(int32_t description, uint8_t *buf, size_t cap)
{
    const char *name;
    switch (description) {
        case 0:   name = "close_notify"; break;
        case 10:  name = "unexpected_message"; break;
        case 20:  name = "bad_record_mac"; break;
        case 21:  name = "decryption_failed"; break;
        case 22:  name = "record_overflow"; break;
        case 30:  name = "decompression_failure"; break;
        case 40:  name = "handshake_failure"; break;
        case 41:  name = "no_certificate"; break;
        case 42:  name = "bad_certificate"; break;
        case 43:  name = "unsupported_certificate"; break;
        case 44:  name = "certificate_revoked"; break;
        case 45:  name = "certificate_expired"; break;
        case 46:  name = "certificate_unknown"; break;
        case 47:  name = "illegal_parameter"; break;
        case 48:  name = "unknown_ca"; break;
        case 49:  name = "access_denied"; break;
        case 50:  name = "decode_error"; break;
        case 51:  name = "decrypt_error"; break;
        case 60:  name = "export_restriction"; break;
        case 70:  name = "protocol_version"; break;
        case 71:  name = "insufficient_security"; break;
        case 80:  name = "internal_error"; break;
        case 86:  name = "inappropriate_fallback"; break;
        case 90:  name = "user_canceled"; break;
        case 100: name = "no_renegotiation"; break;
        case 109: name = "missing_extension"; break;
        case 110: name = "unsupported_extension"; break;
        case 111: name = "certificate_unobtainable"; break;
        case 112: name = "unrecognized_name"; break;
        case 113: name = "bad_certificate_status_response"; break;
        case 114: name = "bad_certificate_hash_value"; break;
        case 115: name = "unknown_psk_identity"; break;
        case 116: name = "certificate_required"; break;
        case 120: name = "no_application_protocol"; break;
        default:  name = "unknown alert"; break;
    }
    return ktls_copy_out(name, strlen(name), buf, cap);
}

size_t ktls_peer_cert(const ktls_session *s, uint8_t *buf, size_t cap)
{
    const mbedtls_x509_crt *crt = mbedtls_ssl_get_peer_cert(&s->ssl);
    if (crt == NULL) return 0;
    return ktls_copy_out(crt->raw.p, crt->raw.len, buf, cap);
}

/* RFC 5929 §4.1: the hash of the certificate's DER, with the hash function of its signature algorithm — except
   that MD5 and SHA-1 become SHA-256. What SCRAM-SHA-256-PLUS binds a login to, as PostgreSQL computes it
   (be_tls_get_certificate_hash): a SHA-224 signature hashes with SHA-224, and a signature whose hash is not one
   of these has no binding at all (0), rather than a guess the server would not share. */
static size_t ktls_end_point_of(const mbedtls_x509_crt *crt, uint8_t *buf, size_t cap)
{
    if (crt == NULL) return 0;
    psa_algorithm_t alg;
    switch (crt->sig_md) {
        case MBEDTLS_MD_MD5:
        case MBEDTLS_MD_SHA1:
        case MBEDTLS_MD_SHA256: alg = PSA_ALG_SHA_256; break;
        case MBEDTLS_MD_SHA224: alg = PSA_ALG_SHA_224; break;
        case MBEDTLS_MD_SHA384: alg = PSA_ALG_SHA_384; break;
        case MBEDTLS_MD_SHA512: alg = PSA_ALG_SHA_512; break;
        default:                return 0;
    }
    uint8_t hash[PSA_HASH_MAX_SIZE];
    size_t len = 0;
    if (psa_hash_compute(alg, crt->raw.p, crt->raw.len, hash, sizeof hash, &len) != PSA_SUCCESS) return 0;
    return ktls_copy_out(hash, len, buf, cap);
}

size_t ktls_end_point(const ktls_session *s, uint8_t *buf, size_t cap)
{
    return ktls_end_point_of(mbedtls_ssl_get_peer_cert(&s->ssl), buf, cap);
}

/* RFC 9266 tls-exporter: 32 bytes of the TLS exporter (RFC 8446 §7.5) with the label "EXPORTER-Channel-Binding" and
   an empty context. TLS 1.3 only: RFC 9266 allows TLS 1.2 only with extended master secret, and tls-server-end-point
   already covers 1.2. 0 before the handshake is over. */
size_t ktls_exporter(ktls_session *s, uint8_t *buf, size_t cap)
{
    if (!mbedtls_ssl_is_handshake_over(&s->ssl)) return 0;
    if (mbedtls_ssl_get_version_number(&s->ssl) != MBEDTLS_SSL_VERSION_TLS1_3) return 0;
    static const char label[] = "EXPORTER-Channel-Binding";
    uint8_t value[32];
    size_t n = 0;
    if (mbedtls_ssl_export_keying_material(&s->ssl, value, sizeof value, label, sizeof label - 1, NULL, 0, 0) == 0)
        n = ktls_copy_out(value, sizeof value, buf, cap);
    mbedtls_platform_zeroize(value, sizeof value);
    return n;
}

/* The names a certificate carries, for a caller that compares them itself (libpq's host-name check), as records
   of [kind u8][length u16, big-endian][bytes]: first the subjectAltName dNSName (kind 1) and iPAddress (kind 2)
   entries in the certificate's order, then every subject commonName (kind 3) in the subject's order. Each value
   is its raw bytes: an embedded NUL, a BMPString CN or an IP address of an odd length is the caller's to judge.
   Other SAN kinds (e-mail, URI, …) are left out, as a host-name check ignores them. */
static size_t ktls_names_of(const mbedtls_x509_crt *crt, uint8_t *buf, size_t cap)
{
    if (crt == NULL) return 0;
    size_t total = 0;
    for (int pass = 0; pass < 2; pass++) {
        const mbedtls_x509_sequence *san = pass == 0 ? &crt->subject_alt_names : NULL;
        for (; san != NULL && san->buf.p != NULL; san = san->next) {
            int type = san->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
            uint8_t kind = type == MBEDTLS_X509_SAN_DNS_NAME ? 1 : type == MBEDTLS_X509_SAN_IP_ADDRESS ? 2 : 0;
            if (kind == 0 || san->buf.len > 0xFFFF) continue;
            uint8_t head[3] = { kind, (uint8_t)(san->buf.len >> 8), (uint8_t)san->buf.len };
            if (total + 3 + san->buf.len <= cap && buf != NULL) {
                memcpy(buf + total, head, 3);
                memcpy(buf + total + 3, san->buf.p, san->buf.len);
            }
            total += 3 + san->buf.len;
        }
        if (pass == 1) {
            for (const mbedtls_x509_name *n = &crt->subject; n != NULL; n = n->next) {
                if (n->oid.p == NULL || MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &n->oid) != 0 || n->val.len > 0xFFFF) continue;
                uint8_t head[3] = { 3, (uint8_t)(n->val.len >> 8), (uint8_t)n->val.len };
                if (total + 3 + n->val.len <= cap && buf != NULL) {
                    memcpy(buf + total, head, 3);
                    memcpy(buf + total + 3, n->val.p, n->val.len);
                }
                total += 3 + n->val.len;
            }
        }
    }
    return total;
}

size_t ktls_peer_names(const ktls_session *s, uint8_t *buf, size_t cap)
{
    return ktls_names_of(mbedtls_ssl_get_peer_cert(&s->ssl), buf, cap);
}

/* ---- a certificate on its own: parsed from PEM or DER, no session --------------------------------------- */

struct ktls_cert {
    mbedtls_x509_crt crt;
};

ktls_cert *ktls_cert_parse(const uint8_t *data, size_t len, int32_t *err)
{
    *err = 0;
    if (ktls_init() != 0) { *err = KTLS_ERR_INPUT; return NULL; }
    ktls_cert *c = calloc(1, sizeof *c);
    if (c == NULL) { *err = KTLS_ERR_NOMEM; return NULL; }
    mbedtls_x509_crt_init(&c->crt);
    int rc;
    if (ktls_is_pem(data, len)) {
        uint8_t *copy = ktls_terminated(data, len);
        if (copy == NULL) { rc = KTLS_ERR_NOMEM; }
        else { rc = mbedtls_x509_crt_parse(&c->crt, copy, len + 1); free(copy); }
    } else {
        rc = mbedtls_x509_crt_parse_der(&c->crt, data, len);
    }
    /* A PEM bundle answers how many of its certificates did not parse; only the first one is kept, and it must
       be there. */
    if (rc == 0 && c->crt.raw.len == 0) rc = MBEDTLS_ERR_X509_CERT_UNKNOWN_FORMAT;
    if (rc > 0 && c->crt.raw.len > 0) rc = 0;
    if (rc != 0) {
        *err = rc > 0 ? MBEDTLS_ERR_X509_CERT_UNKNOWN_FORMAT : rc;
        mbedtls_x509_crt_free(&c->crt);
        free(c);
        return NULL;
    }
    return c;
}

void ktls_cert_free(ktls_cert *c)
{
    if (c == NULL) return;
    mbedtls_x509_crt_free(&c->crt);
    free(c);
}

size_t ktls_cert_der(const ktls_cert *c, uint8_t *buf, size_t cap) { return ktls_copy_out(c->crt.raw.p, c->crt.raw.len, buf, cap); }
size_t ktls_cert_names(const ktls_cert *c, uint8_t *buf, size_t cap) { return ktls_names_of(&c->crt, buf, cap); }
size_t ktls_cert_end_point(const ktls_cert *c, uint8_t *buf, size_t cap) { return ktls_end_point_of(&c->crt, buf, cap); }

size_t ktls_alpn(const ktls_session *s, uint8_t *buf, size_t cap)
{
    const char *p = mbedtls_ssl_get_alpn_protocol(&s->ssl);
    return p == NULL ? 0 : ktls_copy_out(p, strlen(p), buf, cap);
}

size_t ktls_ciphersuite(const ktls_session *s, uint8_t *buf, size_t cap)
{
    const char *p = mbedtls_ssl_get_ciphersuite(&s->ssl);
    return p == NULL ? 0 : ktls_copy_out(p, strlen(p), buf, cap);
}

int32_t ktls_protocol(const ktls_session *s)
{
    if (!mbedtls_ssl_is_handshake_over((mbedtls_ssl_context *)&s->ssl)) return 0;
    return (int32_t)mbedtls_ssl_get_version_number(&s->ssl);
}

/* Every code src/stream.kama and src/config.kama spell as a literal, pinned here: an upgrade that changed
   one fails to compile with the name, rather than misreading an error at run time. */
_Static_assert(17408 >= MBEDTLS_SSL_IN_BUFFER_LEN, "stream.kama CHUNK: a whole record, with its header, tag and padding");
_Static_assert(KTLS_WANT_READ == -1 && KTLS_CLOSED == -2 && KTLS_ERR_NOMEM == -3 && KTLS_TRUNCATED == -7, "stream.kama WANT_READ / CLOSED / NO_MEMORY / TRUNCATED");
_Static_assert(MBEDTLS_ERR_X509_CERT_VERIFY_FAILED == -9984, "stream.kama CERT_VERIFY_FAILED");
_Static_assert(MBEDTLS_ERR_SSL_BAD_CERTIFICATE == -31232, "stream.kama BAD_CERTIFICATE");
_Static_assert(MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE == -30592, "stream.kama FATAL_ALERT");
/* ktls's own flags must stay clear of every flag Mbed TLS defines, and of each other. */
_Static_assert((KTLS_BADCERT_NO_CRL & KTLS_MBEDTLS_FLAGS) == 0, "KTLS_BADCERT_NO_CRL collides");
_Static_assert((KTLS_BADCERT_NAME_CONSTRAINTS & (KTLS_MBEDTLS_FLAGS | KTLS_BADCERT_NO_CRL)) == 0, "KTLS_BADCERT_NAME_CONSTRAINTS collides");
/* src/reasons.kama spells every flag as a literal. */
_Static_assert(MBEDTLS_X509_BADCERT_EXPIRED == 0x1, "reasons.kama BADCERT_EXPIRED");
_Static_assert(MBEDTLS_X509_BADCERT_REVOKED == 0x2, "reasons.kama BADCERT_REVOKED");
_Static_assert(MBEDTLS_X509_BADCERT_CN_MISMATCH == 0x4, "reasons.kama BADCERT_NAME_MISMATCH");
_Static_assert(MBEDTLS_X509_BADCERT_NOT_TRUSTED == 0x8, "reasons.kama BADCERT_NOT_TRUSTED");
_Static_assert(MBEDTLS_X509_BADCERT_MISSING == 0x40, "reasons.kama BADCERT_MISSING");
_Static_assert(MBEDTLS_X509_BADCERT_SKIP_VERIFY == 0x80, "reasons.kama BADCERT_SKIP_VERIFY");
_Static_assert(MBEDTLS_X509_BADCERT_OTHER == 0x100, "reasons.kama BADCERT_OTHER");
_Static_assert(MBEDTLS_X509_BADCERT_FUTURE == 0x200, "reasons.kama BADCERT_FUTURE");
_Static_assert(MBEDTLS_X509_BADCERT_KEY_USAGE == 0x800, "reasons.kama BADCERT_KEY_USAGE");
_Static_assert(MBEDTLS_X509_BADCERT_EXT_KEY_USAGE == 0x1000, "reasons.kama BADCERT_EXT_KEY_USAGE");
_Static_assert(MBEDTLS_X509_BADCERT_NS_CERT_TYPE == 0x2000, "reasons.kama BADCERT_NS_CERT_TYPE");
_Static_assert(MBEDTLS_X509_BADCERT_BAD_MD == 0x4000, "reasons.kama BADCERT_BAD_MD");
_Static_assert(MBEDTLS_X509_BADCERT_BAD_PK == 0x8000, "reasons.kama BADCERT_BAD_PK");
_Static_assert(MBEDTLS_X509_BADCERT_BAD_KEY == 0x10000, "reasons.kama BADCERT_BAD_KEY");
_Static_assert(MBEDTLS_X509_BADCRL_NOT_TRUSTED == 0x10, "reasons.kama BADCRL_NOT_TRUSTED");
_Static_assert(MBEDTLS_X509_BADCRL_EXPIRED == 0x20, "reasons.kama BADCRL_EXPIRED");
_Static_assert(MBEDTLS_X509_BADCRL_FUTURE == 0x400, "reasons.kama BADCRL_FUTURE");
_Static_assert(MBEDTLS_X509_BADCRL_BAD_MD == 0x20000, "reasons.kama BADCRL_BAD_MD");
_Static_assert(MBEDTLS_X509_BADCRL_BAD_PK == 0x40000, "reasons.kama BADCRL_BAD_PK");
_Static_assert(MBEDTLS_X509_BADCRL_BAD_KEY == 0x80000, "reasons.kama BADCRL_BAD_KEY");
_Static_assert(KTLS_BADCERT_NO_CRL == 0x01000000, "reasons.kama BADCERT_NO_CRL");
_Static_assert(KTLS_BADCERT_NAME_CONSTRAINTS == 0x02000000, "reasons.kama BADCERT_NAME_CONSTRAINTS");
_Static_assert(MBEDTLS_SSL_VERSION_TLS1_2 == 771 && MBEDTLS_SSL_VERSION_TLS1_3 == 772, "TLS version numbers");
_Static_assert(KTLS_ERR_NOMEM == -3 && KTLS_ERR_INPUT == -5 && KTLS_ERR_KEY_MISMATCH == -8, "config.kama error codes");
_Static_assert(MBEDTLS_ERR_PK_FILE_IO_ERROR == -15872 && MBEDTLS_ERR_X509_FILE_IO_ERROR == -10496, "config.kama's codes for a file that could not be read");
/* src/algorithms.kama names these by their IANA code points. */
_Static_assert(MBEDTLS_TLS1_3_AES_128_GCM_SHA256 == 0x1301 && MBEDTLS_TLS1_3_AES_256_GCM_SHA384 == 0x1302 &&
               MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256 == 0x1303, "algorithms.kama CipherSuite, TLS 1.3");
_Static_assert(MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 == 0xC02B && MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 == 0xC02C &&
               MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 == 0xC02F && MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 == 0xC030 &&
               MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 == 0xCCA8 &&
               MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 == 0xCCA9, "algorithms.kama CipherSuite, TLS 1.2");
_Static_assert(MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1 == 23 && MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 == 24 &&
               MBEDTLS_SSL_IANA_TLS_GROUP_SECP521R1 == 25 && MBEDTLS_SSL_IANA_TLS_GROUP_X25519 == 29 &&
               MBEDTLS_SSL_IANA_TLS_GROUP_X448 == 30, "algorithms.kama NamedGroup");
_Static_assert(MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256 == 0x0403 && MBEDTLS_TLS1_3_SIG_ECDSA_SECP384R1_SHA384 == 0x0503 &&
               MBEDTLS_TLS1_3_SIG_ECDSA_SECP521R1_SHA512 == 0x0603 && MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256 == 0x0804 &&
               MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA384 == 0x0805 && MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA512 == 0x0806 &&
               MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA256 == 0x0401 && MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA384 == 0x0501 &&
               MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA512 == 0x0601, "algorithms.kama SignatureScheme");
