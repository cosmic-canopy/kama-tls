/* limbo.c — an x509-limbo harness (https://github.com/C2SP/x509-limbo) for this package: each testcase is verified the
   way a ktls client verifies a server's chain in a handshake, with ktls's configuration and callbacks and Mbed TLS's
   own verify step. It reads limbo.json on stdin and writes a LimboResult on stdout, as every x509-limbo harness does,
   and exits non-zero only for an internal error. tools/limbo.sh builds and runs it and checks the result against
   tools/limbo/expected.txt.

   This file is ONE translation unit with csrc/ktls.c, so it reaches the private session and the static callbacks
   without the package exporting anything for it. It is never linked with another ktls.c.

   Per testcase:
   - Configuration, through ktls's own setters: a client configuration verifying fully against a DNS name or an IP
     literal, or chain-only (Verify::Chain) when the testcase names no peer; the trusted certificates as one PEM
     bundle, as trustFile or SSL_CERT_FILE would load them; each CRL, with the Complete rule (OpenSSL's CRL_CHECK_ALL,
     which x509-limbo's OpenSSL harness sets). Then a session, exactly as a caller would make one.
   - The chain as the TLS 1.3 handshake parses it (ssl_tls13_generic.c:521-570): the peer certificate first, then the
     intermediates, into the session's own peer chain, a certificate under 128 bytes or of 64 KiB and over refused,
     one with an unknown algorithm skipped.
   - The verdict from mbedtls_ssl_verify_certificate (ssl_tls.c), the handshake's verify step: the trust chain, the
     CRLs, the profile, ktls's verify callbacks, and the certificate-usage check (serverAuth and digitalSignature).
   - The clock is the testcase's validation time, through mbedtls_platform_set_time (tools/limbo's config header).

   Every context starts with a word saying where the answer came from (`load:`, `handshake:`, `verify:`, `skip:…`,
   `hang:`, `internal:`), which compare.py counts. */
#include "../../csrc/ktls.c"

#include "limbo_json.h"

#include <errno.h>
#include <fnmatch.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/platform.h>

_Static_assert(sizeof(mbedtls_time_t) >= 8, "validation times past 2038 need a 64-bit mbedtls_time_t");

enum { LIMBO_SUCCESS, LIMBO_FAILURE, LIMBO_SKIPPED, LIMBO_HANG };
static const char *const limbo_names[] = { "SUCCESS", "FAILURE", "SKIPPED", "HANG" };

typedef struct {
    int result;
    int internal;          /* the harness failed on this case: it is reported SKIPPED and the run exits 70 */
    char context[4096];
} limbo_outcome;

static mbedtls_time_t limbo_now;

static mbedtls_time_t limbo_clock(mbedtls_time_t *timer)
{
    if (timer != NULL) *timer = limbo_now;
    return limbo_now;
}

static void limbo_say(limbo_outcome *o, int result, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(o->context, sizeof o->context, fmt, ap);
    va_end(ap);
    o->result = result;
}

static void limbo_note(limbo_outcome *o, const char *fmt, ...)
{
    size_t n = strlen(o->context);
    if (n + 3 >= sizeof o->context) return;
    if (n > 0) { memcpy(o->context + n, "; ", 2); n += 2; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(o->context + n, sizeof o->context - n, fmt, ap);
    va_end(ap);
}

static void limbo_internal(limbo_outcome *o, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(o->context, sizeof o->context, "internal: ");
    vsnprintf(o->context + n, sizeof o->context - (size_t)n, fmt, ap);
    va_end(ap);
    o->result = LIMBO_SKIPPED;
    o->internal = 1;
}

static const char *limbo_error(int32_t code)
{
    static char text[512];
    size_t n = ktls_error_text(code, (uint8_t *)text, sizeof text - 1);
    text[n < sizeof text - 1 ? n : sizeof text - 1] = 0;
    return text;
}

/* Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's days_from_civil). */
static int64_t limbo_days(int64_t y, int64_t m, int64_t d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static int limbo_digits(const char *s, int n, int64_t *out)
{
    int64_t v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 0;
}

/* RFC 3339: YYYY-MM-DD[Tt ]HH:MM:SS[.fraction](Z|±HH:MM). The fraction is dropped, which floors the time:
   rfc5280::validity::notbefore-fractional (…:00.999 against a notBefore one second later) must fail. A leap second
   reads as :59. */
static int limbo_parse_time(const char *s, mbedtls_time_t *out)
{
    int64_t y, mo, d, h, mi, se, oh = 0, om = 0;
    if (strlen(s) < 20 || limbo_digits(s, 4, &y) || s[4] != '-' || limbo_digits(s + 5, 2, &mo) || s[7] != '-' ||
        limbo_digits(s + 8, 2, &d) || (s[10] != 'T' && s[10] != 't' && s[10] != ' ') || limbo_digits(s + 11, 2, &h) ||
        s[13] != ':' || limbo_digits(s + 14, 2, &mi) || s[16] != ':' || limbo_digits(s + 17, 2, &se))
        return -1;
    const char *p = s + 19;
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') return -1;
        while (*p >= '0' && *p <= '9') p++;
    }
    int sign = 0;
    if ((*p == 'Z' || *p == 'z') && p[1] == 0) sign = 0;
    else if ((*p == '+' || *p == '-') && strlen(p) == 6 && !limbo_digits(p + 1, 2, &oh) && p[3] == ':' &&
             !limbo_digits(p + 4, 2, &om))
        sign = *p == '+' ? 1 : -1;
    else return -1;
    static const int mdays[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] || h > 23 || mi > 59 || se > 60 || oh > 23 || om > 59)
        return -1;
    if (se == 60) se = 59;
    *out = (mbedtls_time_t)(limbo_days(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - sign * (oh * 3600 + om * 60));
    return 0;
}

static int limbo_has(const json *list, const char *word)
{
    for (size_t i = 0; i < json_count(list); i++) {
        const char *s = json_string(json_at(list, i));
        if (s != NULL && strcmp(s, word) == 0) return 1;
    }
    return 0;
}

/* What ktls cannot be asked: the reason, or NULL to run the testcase. */
static const char *limbo_skip(const json *tc)
{
    const char *kind = json_string(json_get(tc, "validation_kind"));
    if (kind == NULL || strcmp(kind, "SERVER") != 0)
        return kind != NULL && strcmp(kind, "CLIENT") == 0
            ? "skip:client: ktls compares no name on a client's certificate, and has no RFC 822 names"
            : "skip:unknown-validation-kind";
    const json *depth = json_get(tc, "max_chain_depth");
    if (depth != NULL && depth->kind != JSON_NULL)
        return "skip:max-chain-depth: the depth is Mbed TLS's compile-time MBEDTLS_X509_MAX_INTERMEDIATE_CA (8)";
    if (json_count(json_get(tc, "signature_algorithms")) > 0)
        return "skip:signature-algorithms: ktls's algorithms are Mbed TLS's default profile, not a per-call list";
    const json *ku = json_get(tc, "key_usage");
    for (size_t i = 0; i < json_count(ku); i++) {
        const char *s = json_string(json_at(ku, i));
        if (s == NULL || strcmp(s, "digitalSignature") != 0)
            return "skip:key-usage: ktls requires digitalSignature, when the certificate lists key usages, and no other";
    }
    const json *eku = json_get(tc, "extended_key_usage");
    size_t n = json_count(eku);
    if (n > 1 || (n == 1 && !limbo_has(eku, "serverAuth")))
        return "skip:extended-key-usage: ktls requires serverAuth of a server's certificate, and no other";
    const json *name = json_get(tc, "expected_peer_name");
    if (name != NULL && name->kind != JSON_NULL) {
        const char *k = json_string(json_get(name, "kind"));
        if (k == NULL || (strcmp(k, "DNS") != 0 && strcmp(k, "IP") != 0))
            return "skip:peer-name: ktls compares a DNS name or an IP address, nothing else";
    }
    return NULL;
}

/* A PEM certificate to DER, into a buffer the caller frees. */
static unsigned char *limbo_der(const char *pem, size_t *len)
{
    mbedtls_pem_context ctx;
    mbedtls_pem_init(&ctx);
    size_t used = 0;
    unsigned char *der = NULL;
    if (mbedtls_pem_read_buffer(&ctx, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----",
                                (const unsigned char *)pem, NULL, 0, &used) == 0) {
        size_t n = 0;
        const unsigned char *b = mbedtls_pem_get_buffer(&ctx, &n);
        der = malloc(n > 0 ? n : 1);
        if (der != NULL) { memcpy(der, b, n); *len = n; }
    }
    mbedtls_pem_free(&ctx);
    return der;
}

static void limbo_run(const json *tc, int crl_complete, limbo_outcome *o)
{
    memset(o, 0, sizeof *o);
    const char *skip = limbo_skip(tc);
    if (skip != NULL) { limbo_say(o, LIMBO_SKIPPED, "%s", skip); return; }

    const json *vt = json_get(tc, "validation_time");
    if (vt == NULL || vt->kind == JSON_NULL) limbo_now = (mbedtls_time_t)time(NULL);
    else if (json_string(vt) == NULL || limbo_parse_time(json_string(vt), &limbo_now) != 0) {
        limbo_internal(o, "bad validation_time");
        return;
    }
    if (mbedtls_time(NULL) != limbo_now) { limbo_internal(o, "the clock did not take"); return; }

    const json *pn = json_get(tc, "expected_peer_name");
    const char *name = pn != NULL && pn->kind != JSON_NULL ? json_string(json_get(pn, "value")) : NULL;
    const json *trusted = json_get(tc, "trusted_certs");
    const json *crls = json_get(tc, "crls");
    const char *peer = json_string(json_get(tc, "peer_certificate"));
    const json *inter = json_get(tc, "untrusted_intermediates");
    if (peer == NULL) { limbo_internal(o, "no peer_certificate"); return; }

    ktls_config *c = ktls_config_new(0);
    ktls_session *s = NULL;
    mbedtls_x509_crt *chain = NULL;
    size_t nder = 1 + json_count(inter);
    unsigned char **ders = calloc(nder, sizeof *ders);
    size_t *lens = calloc(nder, sizeof *lens);
    char *bundle = NULL;
    if (c == NULL || ders == NULL || lens == NULL) { limbo_internal(o, "out of memory"); goto done; }

    int32_t rc = ktls_config_verify(c, name != NULL ? 2 : 1);
    if (rc != 0) { limbo_internal(o, "verify mode: %s", limbo_error(rc)); goto done; }

    /* The trusted certificates as one bundle: a certificate Mbed TLS cannot parse is skipped and counted, as in
       trustFile, and the call fails only when none parses. */
    size_t total = 1;
    for (size_t i = 0; i < json_count(trusted); i++) total += json_at(trusted, i)->len + 1;
    bundle = malloc(total);
    if (bundle == NULL) { limbo_internal(o, "out of memory"); goto done; }
    size_t at = 0;
    for (size_t i = 0; i < json_count(trusted); i++) {
        const json *t = json_at(trusted, i);
        memcpy(bundle + at, t->text, t->len);
        at += t->len;
        bundle[at++] = '\n';
    }
    bundle[at] = 0;
    int32_t trust_rc = json_count(trusted) > 0 ? ktls_config_trust_pem(c, (const uint8_t *)bundle, at) : 0;
    if (trust_rc < 0) { limbo_say(o, LIMBO_FAILURE, "load: no trusted certificate parsed: %s", limbo_error(trust_rc)); goto done; }

    for (size_t i = 0; i < json_count(crls); i++) {
        const json *crl = json_at(crls, i);
        rc = ktls_config_crl_pem(c, (const uint8_t *)crl->text, crl->len);
        if (rc != 0) { limbo_say(o, LIMBO_FAILURE, "load: CRL %zu refused: %s", i, limbo_error(rc)); goto done; }
    }
    if (json_count(crls) > 0 && (rc = ktls_config_crl_complete(c, crl_complete)) != 0) {
        limbo_internal(o, "revocation mode: %s", limbo_error(rc));
        goto done;
    }

    s = ktls_session_new(c, name, &rc);
    if (s == NULL) {
        limbo_say(o, LIMBO_FAILURE, "load: no session: %s", limbo_error(rc));
        if (trust_rc > 0) limbo_note(o, "%d trusted certificate(s) skipped", (int)trust_rc);
        goto done;
    }

    /* As the TLS 1.3 handshake takes the server's Certificate message (ssl_tls13_generic.c:487-570). */
    size_t list = 0;
    for (size_t i = 0; i < nder; i++) {
        const char *pem = i == 0 ? peer : json_string(json_at(inter, i - 1));
        if (pem == NULL || (ders[i] = limbo_der(pem, &lens[i])) == NULL) {
            limbo_internal(o, "certificate %zu is not a PEM certificate", i);
            goto done;
        }
        list += 3 + lens[i] + 2;
    }
    chain = calloc(1, sizeof *chain);
    if (chain == NULL) { limbo_internal(o, "out of memory"); goto done; }
    mbedtls_x509_crt_init(chain);
    s->ssl.session_negotiate->peer_cert = chain;   /* the session owns it now, as in a handshake */
    int skipped = 0;
    for (size_t i = 0; i < nder; i++) {
        if (lens[i] < 128 || lens[i] >= 0x10000) {
            limbo_say(o, LIMBO_FAILURE, "handshake: certificate %zu is %zu bytes, and TLS 1.3 takes 128 to 65535", i,
                      lens[i]);
            goto done;
        }
        rc = mbedtls_x509_crt_parse_der(chain, ders[i], lens[i]);
        if (rc == MBEDTLS_ERR_X509_UNKNOWN_OID) skipped++;
        else if (rc == MBEDTLS_ERR_X509_ALLOC_FAILED) { limbo_internal(o, "out of memory"); goto done; }
        else if (rc != 0) {
            limbo_say(o, LIMBO_FAILURE, "handshake: certificate %zu refused: %s", i, limbo_error(rc));
            goto done;
        }
    }

    if (s->ssl.tls_version != MBEDTLS_SSL_VERSION_TLS1_3 || s->ssl.conf->endpoint != MBEDTLS_SSL_IS_CLIENT) {
        /* Under TLS 1.2 the usage check reads the ciphersuite, which is NULL here (ssl_tls.c:8657-8661). */
        limbo_internal(o, "the session is not a TLS 1.3 client");
        goto done;
    }
#if defined(MBEDTLS_SSL_SRV_C) && defined(MBEDTLS_SSL_SERVER_NAME_INDICATION)
    int authmode = s->ssl.handshake->sni_authmode != MBEDTLS_SSL_VERIFY_UNSET ? s->ssl.handshake->sni_authmode
                                                                              : s->ssl.conf->authmode;
#else
    int authmode = s->ssl.conf->authmode;
#endif
    rc = mbedtls_ssl_verify_certificate(&s->ssl, authmode, chain, NULL, NULL);
    uint32_t flags = s->ssl.session_negotiate->verify_result;
    if (rc == 0) limbo_say(o, LIMBO_SUCCESS, "");
    else if (rc == MBEDTLS_ERR_X509_FATAL_ERROR) limbo_say(o, LIMBO_FAILURE, "verify: %s", limbo_error(rc));
    else {
        char text[1200];
        size_t n = ktls_verify_text(flags, (uint8_t *)text, sizeof text - 1);
        text[n < sizeof text - 1 ? n : sizeof text - 1] = 0;
        limbo_say(o, LIMBO_FAILURE, "verify: %s: %s", limbo_error(rc), n > 0 ? text : "no flags");
    }
    if (trust_rc > 0) limbo_note(o, "note: %d trusted certificate(s) skipped", (int)trust_rc);
    if (skipped > 0) limbo_note(o, "note: %d certificate(s) with an unknown algorithm skipped", skipped);
    /* A server would send its own chain, not x509-limbo's whole pool of intermediates, so these are notes, not
       verdicts. Mbed TLS refuses a certificate list of 64 KiB or more (ssl_tls13_generic.c:488), and cannot reassemble
       a handshake message larger than its input buffer (ssl_msg.c:3113). */
    if (list >= 0x10000) limbo_note(o, "note: size: the certificate list is %zu bytes, over 65535", list);
    else if (8 + list > MBEDTLS_SSL_IN_CONTENT_LEN)
        limbo_note(o, "note: size: the Certificate message is %zu bytes, over the %d-byte input buffer", 8 + list,
                   MBEDTLS_SSL_IN_CONTENT_LEN);

done:
    ktls_session_free(s);
    ktls_config_release(c);
    for (size_t i = 0; ders != NULL && i < nder; i++) free(ders[i]);
    free(ders);
    free(lens);
    free(bundle);
}

/* A testcase in a child process, killed after `timeout` seconds: HANG. A child that dies is an internal error. */
static void limbo_run_forked(const json *tc, int crl_complete, int timeout, limbo_outcome *o)
{
    memset(o, 0, sizeof *o);
    int fds[2];
    fflush(stdout);
    fflush(stderr);
    if (pipe(fds) != 0) { limbo_internal(o, "pipe: %s", strerror(errno)); return; }
    pid_t pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); limbo_internal(o, "fork: %s", strerror(errno)); return; }
    if (pid == 0) {
        close(fds[0]);
        limbo_outcome mine;
        limbo_run(tc, crl_complete, &mine);
        const char *p = (const char *)&mine;
        size_t left = sizeof mine;
        while (left > 0) {
            ssize_t w = write(fds[1], p, left);
            if (w <= 0) _exit(1);
            p += w;
            left -= (size_t)w;
        }
        _exit(0);
    }
    close(fds[1]);
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    char *p = (char *)o;
    size_t got = 0;
    int hung = 0;
    while (got < sizeof *o) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed = (long)(now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
        long left = (long)timeout * 1000 - elapsed;
        if (left <= 0) { hung = 1; break; }
        struct pollfd pfd = { fds[0], POLLIN, 0 };
        int r = poll(&pfd, 1, (int)left);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) continue;
        ssize_t n = read(fds[0], p + got, sizeof *o - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fds[0]);
    if (hung) kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (hung) {
        memset(o, 0, sizeof *o);
        limbo_say(o, LIMBO_HANG, "hang: no answer within %d s", timeout);
    } else if (got != sizeof *o || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        memset(o, 0, sizeof *o);
        limbo_internal(o, "the testcase's process died (%s %d)", WIFSIGNALED(status) ? "signal" : "status",
                       WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
    }
}

static char *limbo_read_all(FILE *in, size_t *len)
{
    size_t cap = 1 << 26, n = 0;
    char *buf = malloc(cap);
    while (buf != NULL) {
        n += fread(buf + n, 1, cap - n, in);
        if (n < cap) break;
        char *more = realloc(buf, cap * 2);
        if (more == NULL) { free(buf); return NULL; }
        buf = more;
        cap *= 2;
    }
    if (buf == NULL || ferror(in)) { free(buf); return NULL; }
    *len = n;
    return buf;
}

static size_t limbo_psa_slots(void)
{
    mbedtls_psa_stats_t stats;
    mbedtls_psa_get_stats(&stats);
    return stats.volatile_slots;
}

int main(int argc, char **argv)
{
    int crl_complete = 1, timeout = 5, fork_all = 0, no_fork = 0;
    const char *only = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--crl") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "complete") == 0) crl_complete = 1;
            else if (strcmp(argv[i], "listed") == 0) crl_complete = 0;
            else { fprintf(stderr, "limbo: --crl takes complete or listed\n"); return 2; }
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout = atoi(argv[++i]);
        else if (strcmp(argv[i], "--fork-all") == 0) fork_all = 1;
        else if (strcmp(argv[i], "--no-fork") == 0) no_fork = 1;
        else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) only = argv[++i];
        else {
            fprintf(stderr, "usage: limbo [--crl complete|listed] [--timeout S] [--fork-all|--no-fork] [--id GLOB] "
                            "< limbo.json > results.json\n");
            return 2;
        }
    }
    if (timeout < 1) timeout = 1;

    mbedtls_platform_set_time(limbo_clock);
    if (ktls_init() != 0) { fprintf(stderr, "limbo: ktls_init failed\n"); return 70; }
    size_t slots = limbo_psa_slots();

    size_t len = 0;
    char *text = limbo_read_all(stdin, &len);
    if (text == NULL) { fprintf(stderr, "limbo: cannot read stdin\n"); return 70; }
    char err[256];
    json_doc *doc = json_parse(text, len, err, sizeof err);
    free(text);
    if (doc == NULL) { fprintf(stderr, "limbo: limbo.json: %s\n", err); return 70; }
    const json *root = json_root(doc);
    const json *version = json_get(root, "version");
    const json *cases = json_get(root, "testcases");
    if (version == NULL || version->kind != JSON_NUMBER || strcmp(version->text, "1") != 0 ||
        cases == NULL || cases->kind != JSON_ARRAY) {
        fprintf(stderr, "limbo: not a version 1 limbo.json\n");
        json_free(doc);
        return 70;
    }

    size_t n = json_count(cases);
    limbo_outcome *out = calloc(n > 0 ? n : 1, sizeof *out);
    const char **ids = calloc(n > 0 ? n : 1, sizeof *ids);
    if (out == NULL || ids == NULL) { fprintf(stderr, "limbo: out of memory\n"); return 70; }
    size_t ran = 0, internal = 0;
    size_t tally[4] = { 0 };
    for (size_t i = 0; i < n; i++) {
        const json *tc = json_at(cases, i);
        const char *id = json_string(json_get(tc, "id"));
        if (id == NULL) { fprintf(stderr, "limbo: testcase %zu has no id\n", i); return 70; }
        if (only != NULL && fnmatch(only, id, 0) != 0) continue;
        int isolate = !no_fork && (fork_all || limbo_has(json_get(tc, "features"), "denial-of-service"));
        if (isolate) limbo_run_forked(tc, crl_complete, timeout, &out[ran]);
        else limbo_run(tc, crl_complete, &out[ran]);
        if (!isolate && limbo_psa_slots() != slots) {
            limbo_internal(&out[ran], "a PSA key slot leaked");
            slots = limbo_psa_slots();
        }
        if (out[ran].internal) {
            internal++;
            fprintf(stderr, "limbo: %s: %s\n", id, out[ran].context);
        }
        tally[out[ran].result]++;
        ids[ran++] = id;
    }

    printf("{\"version\":1,\"harness\":");
    char harness[64];
    snprintf(harness, sizeof harness, "kama-tls (Mbed TLS %s)", (const char *)ktls_version());
    json_put_string(stdout, harness, strlen(harness));
    printf(",\"results\":[");
    for (size_t i = 0; i < ran; i++) {
        printf(i == 0 ? "\n{\"id\":" : ",\n{\"id\":");
        json_put_string(stdout, ids[i], strlen(ids[i]));
        printf(",\"actual_result\":\"%s\",\"context\":", limbo_names[out[i].result]);
        if (out[i].context[0] == 0) printf("null");
        else json_put_string(stdout, out[i].context, strlen(out[i].context));
        printf("}");
    }
    printf("\n]}\n");
    fflush(stdout);
    fprintf(stderr, "limbo: %zu testcases: %zu SUCCESS, %zu FAILURE, %zu SKIPPED, %zu HANG; %zu internal errors\n", ran,
            tally[LIMBO_SUCCESS], tally[LIMBO_FAILURE], tally[LIMBO_SKIPPED], tally[LIMBO_HANG], internal);
    free(out);
    free(ids);
    json_free(doc);
    return internal > 0 || ferror(stdout) ? 70 : 0;
}
