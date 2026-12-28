/* See ktls_fuzz.h. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS   /* mbedtls_psa_stats_t's fields */

#include "ktls_fuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/platform.h>
#include <mbedtls/platform_time.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#if !defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG) || !defined(MBEDTLS_PLATFORM_TIME_ALT) || \
    !defined(MBEDTLS_PLATFORM_MS_TIME_ALT)
#error "the fuzz harnesses need tools/fuzz/ktls_fuzz_crypto_config.h (tools/fuzz.sh builds with it)"
#endif

/* ---- Random: SplitMix64, one stream per party ----------------------------------------------------------------- */

static uint64_t fuzz_state[FUZZ_PARTIES];
static int fuzz_party = FUZZ_CONFIG;

void fuzz_rng_reset(int party, uint32_t variant)
{
    fuzz_state[party] = 0x6b746c732d66757aULL ^ ((uint64_t)party << 56) ^ ((uint64_t)variant * 0x9E3779B97F4A7C15ULL);
}

void fuzz_rng_party(int party) { fuzz_party = party; }

static uint64_t fuzz_next(uint64_t *x)
{
    uint64_t z = (*x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context, uint8_t *output,
                                             size_t output_size, size_t *output_length)
{
    (void)context;
    uint64_t *x = &fuzz_state[fuzz_party];
    for (size_t i = 0; i < output_size; i += 8) {
        uint64_t v = fuzz_next(x);
        size_t n = output_size - i < 8 ? output_size - i : 8;
        memcpy(output + i, &v, n);
    }
    *output_length = output_size;
    return PSA_SUCCESS;
}

/* ---- The clock ------------------------------------------------------------------------------------------------ */

static mbedtls_time_t fuzz_now;

static mbedtls_time_t fuzz_time(mbedtls_time_t *timer)
{
    if (timer != NULL) *timer = fuzz_now;
    return fuzz_now;
}

mbedtls_ms_time_t mbedtls_ms_time(void) { return (mbedtls_ms_time_t)fuzz_now * 1000; }

static int64_t fuzz_days(int64_t y, int64_t m, int64_t d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

/* ---- Files ---------------------------------------------------------------------------------------------------- */

static const char *fuzz_dir;

const char *fuzz_cert(const char *name)
{
    static char path[4096];
    snprintf(path, sizeof path, "%s/%s", fuzz_dir, name);
    return path;
}

unsigned char *fuzz_read(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) { fprintf(stderr, "fuzz: cannot open %s (run tools/gen-certs.sh)\n", path); exit(2); }
    size_t cap = 4096, n = 0;
    unsigned char *buf = malloc(cap + 1);
    for (;;) {
        if (buf == NULL) { fprintf(stderr, "fuzz: out of memory\n"); exit(2); }
        n += fread(buf + n, 1, cap - n, f);
        if (n < cap) break;
        cap *= 2;
        buf = realloc(buf, cap + 1);
    }
    fclose(f);
    buf[n] = 0;
    *len = n;
    return buf;
}

void fuzz_init(void)
{
    static int ready;
    if (ready) return;
    ready = 1;
    fuzz_dir = getenv("KTLS_FUZZ_CERTS");
    if (fuzz_dir == NULL || fuzz_dir[0] == 0) fuzz_dir = "out/test-certs";
    fuzz_now = 0;
    mbedtls_platform_set_time(fuzz_time);
    fuzz_rng_reset(FUZZ_CONFIG, 0);
    fuzz_rng_party(FUZZ_CONFIG);
    if (ktls_init() != 0) { fprintf(stderr, "fuzz: ktls_init failed\n"); exit(2); }
    size_t len;
    unsigned char *pem = fuzz_read(fuzz_cert("ca.crt"), &len);
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    if (mbedtls_x509_crt_parse(&ca, pem, len + 1) != 0) { fprintf(stderr, "fuzz: ca.crt does not parse\n"); exit(2); }
    const mbedtls_x509_time *t = &ca.valid_from;
    fuzz_now = (mbedtls_time_t)(fuzz_days(t->year, t->mon, t->day) * 86400 + t->hour * 3600 + t->min * 60 + t->sec +
                                86400);
    mbedtls_x509_crt_free(&ca);
    free(pem);
    if (mbedtls_time(NULL) != fuzz_now) { fprintf(stderr, "fuzz: the clock did not take\n"); exit(2); }
}

/* ---- Configurations ------------------------------------------------------------------------------------------- */

static const char fuzz_key_pw[] = "kama-tls test key pw";   /* tools/gen-certs.sh's KEY_PASSWORD */

static void fuzz_must(int32_t rc, const char *what)
{
    if (rc < 0) { fprintf(stderr, "fuzz: building a configuration: %s answered %d\n", what, (int)rc); exit(2); }
}

static void fuzz_identity(ktls_config *c, const char *name)
{
    char crt[64], key[64];
    snprintf(crt, sizeof crt, "%s.crt", name);
    snprintf(key, sizeof key, "%s.key", name);
    char crt_path[4096];
    snprintf(crt_path, sizeof crt_path, "%s", fuzz_cert(crt));
    fuzz_must(ktls_config_identity_files(c, crt_path, fuzz_cert(key), NULL), name);
}

static void fuzz_alpn(ktls_config *c)
{
    fuzz_must(ktls_config_alpn(c, (const uint8_t *)"h2", 2), "alpn");
    fuzz_must(ktls_config_alpn(c, (const uint8_t *)"http/1.1", 8), "alpn");
}

/* The ticket keys are the configuration's only random draw, so its stream is reset right before them: the targets and
   the seed recorder then hold the same keys, and a recorded resumption opens. */
static void fuzz_tickets(ktls_config *c, uint32_t salt)
{
    fuzz_rng_reset(FUZZ_CONFIG, salt);
    fuzz_rng_party(FUZZ_CONFIG);
    fuzz_must(ktls_config_session_tickets(c, 3600), "session_tickets");
}

/* One suite per version, SHA-256 signatures, and one group. */
static void fuzz_narrow(ktls_config *c, uint16_t group)
{
    static const uint16_t suites[] = { 0x1301, 0xC02F }, sig_algs[] = { 0x0804, 0x0401 };
    fuzz_must(ktls_config_suites(c, suites, 2), "suites");
    fuzz_must(ktls_config_sig_algs(c, sig_algs, 2), "sig_algs");
    fuzz_must(ktls_config_groups(c, &group, 1), "groups");
}

/* S0  one RSA identity.
   S1  six identities (SNI scoring, the common name among the names), ALPN, tickets.
   S2  a client certificate required, against the CA with its CRL, Complete revocation.
   S3  TLS 1.2 only, with tickets (a TLS 1.2 handshake declines to issue one) and ALPN.
   S4  an ECDSA identity, TLS 1.3 only, a client certificate asked for (verify 3), key logging.
   S5  narrowed to P-384, one suite per version and SHA-256 signatures, with tickets: a client whose first key share is
       X25519 is sent a HelloRetryRequest.
   S6  a chain through an intermediate CA, TLS 1.2 only, and a client certificate required: with C14, both sides send an
       intermediate in the clear, whose extensions ktls reads itself (ktls_name_constrained). */
ktls_config *fuzz_server_config(int v)
{
    static ktls_config *built[FUZZ_SERVER_VARIANTS];
    if (built[v] != NULL) return built[v];
    fuzz_init();
    int party = fuzz_party;
    fuzz_rng_party(FUZZ_CONFIG);
    ktls_config *c = ktls_config_new(1);
    if (c == NULL) { fprintf(stderr, "fuzz: out of memory\n"); exit(2); }
    switch (v) {
        case 0: fuzz_identity(c, "server"); break;
        case 1:
            fuzz_identity(c, "server");
            fuzz_identity(c, "server-ec");
            fuzz_identity(c, "sni-other");
            fuzz_identity(c, "sni-wild");
            fuzz_identity(c, "sni-exact");
            fuzz_identity(c, "sni-cn");
            fuzz_must(ktls_config_cn_fallback(c, 1), "cn_fallback");
            fuzz_alpn(c);
            fuzz_tickets(c, 1);
            break;
        case 2:
            fuzz_identity(c, "server");
            fuzz_must(ktls_config_verify(c, 2), "verify");
            fuzz_must(ktls_config_trust_file(c, fuzz_cert("ca.crt")), "trust_file");
            fuzz_must(ktls_config_crl_file(c, fuzz_cert("revoked.crl")), "crl_file");
            fuzz_must(ktls_config_crl_complete(c, 1), "crl_complete");
            break;
        case 3:
            fuzz_identity(c, "server");
            fuzz_must(ktls_config_versions(c, 0x0303, 0x0303), "versions");
            fuzz_alpn(c);
            fuzz_tickets(c, 3);
            break;
        case 4:
            fuzz_identity(c, "server-ec");
            fuzz_must(ktls_config_versions(c, 0x0304, 0x0304), "versions");
            fuzz_must(ktls_config_verify(c, 3), "verify");
            break;
        case 6:
            fuzz_identity(c, "via-ica-tls-server");
            fuzz_must(ktls_config_verify(c, 2), "verify");
            fuzz_must(ktls_config_trust_file(c, fuzz_cert("ca.crt")), "trust_file");
            fuzz_must(ktls_config_versions(c, 0x0303, 0x0303), "versions");
            break;
        default:
            fuzz_identity(c, "server");
            fuzz_narrow(c, 24);
            fuzz_tickets(c, 5);
            break;
    }
    fuzz_rng_party(party);
    return built[v] = c;
}

int fuzz_server_keylog(int v) { return v == 4; }

/* C0  Full, "localhost".               C5  Full, TLS 1.2 only: the server's Certificate is in the clear.
   C1  Full, "127.0.0.1" (the IP path).  C6  Full, tickets, ALPN, key logging; a target then resumes.
   C2  Chain, no name (no SNI).          C7  Full, a client certificate from an encrypted PKCS#8 key.
   C3  Chain, "wrong.example".          C8  verify none.
   C4  Full, the CA's CRL and another CA's, Complete revocation.
   C9  Full, a client certificate, TLS 1.2 only: the client's Certificate is in the clear.
   C10 Full, "127.0.0.1", TLS 1.2 only, and C11 the same for "::1": the IP path on a certificate in the clear.
   C12 Full, narrowed to P-521, one suite per version and SHA-256 signatures.
   C13 Full, "cn-only.test", which only a common name carries, with the fallback to it.
   C14 Full, a client certificate through an intermediate CA, TLS 1.2 only.
   C5 also logs keys, for TLS 1.2's key-log line. */
ktls_config *fuzz_client_config(int v)
{
    static ktls_config *built[FUZZ_CLIENT_VARIANTS];
    if (built[v] != NULL) return built[v];
    fuzz_init();
    int party = fuzz_party;
    fuzz_rng_party(FUZZ_CONFIG);
    ktls_config *c = ktls_config_new(0);
    if (c == NULL) { fprintf(stderr, "fuzz: out of memory\n"); exit(2); }
    if (v != 8) fuzz_must(ktls_config_trust_file(c, fuzz_cert("ca.crt")), "trust_file");
    switch (v) {
        case 2: case 3: fuzz_must(ktls_config_verify(c, 1), "verify"); break;
        case 4:
            fuzz_must(ktls_config_crl_file(c, fuzz_cert("revoked.crl")), "crl_file");
            fuzz_must(ktls_config_crl_file(c, fuzz_cert("other-ca.crl")), "crl_file");
            fuzz_must(ktls_config_crl_complete(c, 1), "crl_complete");
            break;
        case 5: case 10: case 11: fuzz_must(ktls_config_versions(c, 0x0303, 0x0303), "versions"); break;
        case 6: fuzz_alpn(c); fuzz_tickets(c, 106); break;
        case 7: case 9: {
            char crt[4096];
            snprintf(crt, sizeof crt, "%s", fuzz_cert("client.crt"));
            fuzz_must(ktls_config_identity_files(c, crt, fuzz_cert("client-pkcs8.key"), fuzz_key_pw), "client identity");
            if (v == 9) fuzz_must(ktls_config_versions(c, 0x0303, 0x0303), "versions");
            break;
        }
        case 8: fuzz_must(ktls_config_verify(c, 0), "verify"); break;
        case 12: fuzz_narrow(c, 25); break;
        case 13: fuzz_must(ktls_config_cn_fallback(c, 1), "cn_fallback"); break;
        case 14:
            fuzz_identity(c, "via-ica-tls-client");
            fuzz_must(ktls_config_versions(c, 0x0303, 0x0303), "versions");
            break;
        default: break;
    }
    fuzz_rng_party(party);
    return built[v] = c;
}

const char *fuzz_client_name(int v)
{
    switch (v) {
        case 1: case 10: return "127.0.0.1";
        case 11: return "::1";
        case 2: return NULL;
        case 3: return "wrong.example";
        case 13: return "cn-only.test";
        default: return "localhost";
    }
}

int fuzz_client_keylog(int v) { return v == 5 || v == 6; }

/* ---- The pump ------------------------------------------------------------------------------------------------- */

/* The room is exactly n, so AddressSanitizer sees one byte too many. */
void fuzz_feed(ktls_session *s, const uint8_t *data, size_t n)
{
    if (n == 0) return;
    uint8_t *at = ktls_in_room(s, n);
    if (at == NULL) abort();
    memcpy(at, data, n);
    if (ktls_in_added(s, n) != 0) abort();
}

/* A piece at a time, as over a transport that takes only part of what it is given. Every pending byte is read, as a
   transport may, so AddressSanitizer sees one that is not the session's. */
static void fuzz_drain(fuzz_side *f, fuzz_sink sink, void *ctx)
{
    static volatile uint8_t seen;
    size_t n;
    while ((n = ktls_out_pending(f->s)) > 0) {
        const uint8_t *out = ktls_out_data(f->s);
        for (size_t i = 0; i < n; i++) seen ^= out[i];
        if (n > 1024) n = 1024;
        if (sink != NULL) sink(ctx, out, n);
        ktls_out_consume(f->s, n);
        f->progress = 1;
    }
}

void fuzz_step(fuzz_side *f, fuzz_sink sink, void *ctx)
{
    f->progress = 0;
    fuzz_drain(f, sink, ctx);
    if (!f->done && !f->failed) {
        int32_t rc = ktls_handshake(f->s);
        if (rc == KTLS_OK) { f->done = 1; f->progress = 1; }
        else if (rc != KTLS_WANT_READ) { f->failed = 1; f->progress = 1; fuzz_probe_error(f->s, rc); }
        fuzz_drain(f, sink, ctx);
    }
    if (f->done && !f->failed && !f->closed) {
        if (f->client && !f->wrote) {
            int32_t rc = ktls_write(f->s, (const uint8_t *)"ping", 4);
            if (rc > 0) { f->wrote = 1; f->progress = 1; }
            else if (rc != KTLS_WANT_READ) { f->failed = 1; fuzz_probe_error(f->s, rc); }
        }
        while (!f->failed && !f->closed) {
            uint8_t buf[512];
            int32_t rc = ktls_read(f->s, buf, sizeof buf);
            if (rc > 0) {
                f->progress = 1;
                if (!f->client && !f->wrote) {
                    int32_t w = ktls_write(f->s, (const uint8_t *)"pong", 4);
                    if (w > 0) f->wrote = 1;
                    else if (w != KTLS_WANT_READ) { f->failed = 1; fuzz_probe_error(f->s, w); }
                }
                if (f->client) { ktls_close_notify(f->s); f->closed = 1; }
            } else if (rc == KTLS_CLOSED) {
                if (!f->client) ktls_close_notify(f->s);
                f->closed = 1;
                f->progress = 1;
            } else if (rc == KTLS_WANT_READ) {
                break;
            } else {
                f->failed = 1;
                f->progress = 1;
                fuzz_probe_error(f->s, rc);
            }
        }
        fuzz_drain(f, sink, ctx);
    }
}

/* ---- Probes --------------------------------------------------------------------------------------------------- */

typedef size_t (*fuzz_answer)(const ktls_session *s, uint8_t *buf, size_t cap);

static void fuzz_ask_with(size_t n, const ktls_session *s, fuzz_answer f, size_t (*g)(ktls_session *, uint8_t *, size_t))
{
    ktls_session *m = (ktls_session *)s;
    if (n == 0) return;
    if (n > (1u << 24)) { fprintf(stderr, "fuzz: an answer claims %zu bytes\n", n); abort(); }
    if (n > 1) {
        uint8_t *shorter = malloc(n - 1);
        size_t got = f != NULL ? f(s, shorter, n - 1) : g(m, shorter, n - 1);
        if (got != n) { fprintf(stderr, "fuzz: an answer changed its length (%zu, then %zu)\n", n, got); abort(); }
        free(shorter);
    }
    uint8_t *fits = malloc(n);
    size_t got = f != NULL ? f(s, fits, n) : g(m, fits, n);
    if (got != n) { fprintf(stderr, "fuzz: an answer changed its length (%zu, then %zu)\n", n, got); abort(); }
    free(fits);
}

static void fuzz_ask(const ktls_session *s, fuzz_answer f) { fuzz_ask_with(f(s, NULL, 0), s, f, NULL); }

void fuzz_probe(ktls_session *s)
{
    fuzz_ask(s, ktls_peer_cert);
    fuzz_ask(s, ktls_end_point);
    fuzz_ask(s, ktls_peer_names);
    fuzz_ask(s, ktls_alpn);
    fuzz_ask(s, ktls_ciphersuite);
    fuzz_ask(s, ktls_sni);
    fuzz_ask_with(ktls_exporter(s, NULL, 0), s, NULL, ktls_exporter);
    (void)ktls_protocol(s);
    (void)ktls_cert_requested(s);
    (void)ktls_resumed(s);
    (void)ktls_key_bits(s);
    (void)ktls_in_pending(s);
    (void)ktls_out_pending(s);
    (void)ktls_staging(s);
    uint32_t flags = ktls_verify_flags(s);
    size_t n = ktls_verify_text(flags, NULL, 0);
    if (n > 0) {
        uint8_t *b = malloc(n);
        if (ktls_verify_text(flags, b, n) != n) abort();
        free(b);
    }
    /* Key-log text is taken, so it is read in two pieces: an odd split must not lose or overrun a byte. */
    size_t pending = ktls_keylog_pending(s);
    if (pending > 0) {
        uint8_t *b = malloc(pending);
        size_t first = ktls_keylog_take(s, b, pending / 2 + 1 > pending ? pending : pending / 2 + 1);
        size_t second = ktls_keylog_take(s, b + first, pending - first);
        if (first + second != pending || ktls_keylog_pending(s) != 0) abort();
        free(b);
    }
}

void fuzz_probe_error(ktls_session *s, int32_t rc)
{
    size_t n = ktls_error_text(rc, NULL, 0);
    uint8_t *b = malloc(n > 0 ? n : 1);
    if (ktls_error_text(rc, b, n) != n) abort();
    free(b);
    int32_t alert = ktls_fatal_alert(s);
    n = ktls_alert_name(alert, NULL, 0);
    b = malloc(n > 0 ? n : 1);
    if (ktls_alert_name(alert, b, n) != n) abort();
    free(b);
    fuzz_probe(s);
}

size_t fuzz_slots(void)
{
    mbedtls_psa_stats_t stats;
    mbedtls_psa_get_stats(&stats);
    return stats.volatile_slots;
}

void fuzz_check_slots(size_t before, const char *where)
{
    size_t now = fuzz_slots();
    if (now != before) {
        fprintf(stderr, "fuzz: %s: %zu PSA key slots in use, %zu before: a key leaked\n", where, now, before);
        abort();
    }
}
