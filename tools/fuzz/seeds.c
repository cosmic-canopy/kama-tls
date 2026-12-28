/* seeds — record the fuzz targets' starting corpus: a ktls client and a ktls server, both from tools/fuzz/ktls_fuzz.c's
   configurations, run against each other through the buffer API, and each side's received bytes become a seed for the
   target that plays that side. Each party draws from its own random stream, reset as the target resets it, so the
   target replays a seed to the end of the connection (tools/fuzz.sh checks that it does). Then the static seeds for
   fuzz_cert and fuzz_load, from the test certificates.

   seeds OUT_DIR    writes OUT_DIR/<target>/<label>, and fails when a pairing does not complete. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS   /* a session's early-data fields */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <mbedtls/ssl.h>

#include "ktls_fuzz.h"

typedef struct {
    uint8_t *data;
    size_t len, cap;
} fuzz_bytes;

static void fuzz_append(fuzz_bytes *b, const uint8_t *d, size_t n)
{
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2;
        b->data = realloc(b->data, b->cap);
        if (b->data == NULL) abort();
    }
    memcpy(b->data + b->len, d, n);
    b->len += n;
}

typedef struct {
    ktls_session *to;
    fuzz_bytes *record;
} fuzz_wire;

static void fuzz_carry(void *ctx, const uint8_t *buf, size_t len)
{
    fuzz_wire *w = ctx;
    fuzz_feed(w->to, buf, len);
    fuzz_append(w->record, buf, len);
}

static const char *fuzz_out;

static void fuzz_mkdir(const char *path)
{
    if (mkdir(path, 0755) != 0 && errno != EEXIST) { perror(path); exit(1); }
}

static void fuzz_write(const char *target, const char *label, const uint8_t *head, size_t head_len,
                       const uint8_t *body, size_t body_len)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", fuzz_out, target);
    fuzz_mkdir(path);
    snprintf(path, sizeof path, "%s/%s/%s", fuzz_out, target, label);
    FILE *f = fopen(path, "wb");
    if (f == NULL || (head_len > 0 && fwrite(head, 1, head_len, f) != head_len) ||
        (body_len > 0 && fwrite(body, 1, body_len, f) != body_len) || fclose(f) != 0) {
        perror(path);
        exit(1);
    }
}

/* A stream seed and a copy fed five bytes at a time (chunk index 3). */
static void fuzz_write_stream(const char *target, const char *label, int variant, const fuzz_bytes *b)
{
    uint8_t head[2] = { (uint8_t)variant, 0 };
    fuzz_write(target, label, head, 2, b->data, b->len);
    char again[256];
    snprintf(again, sizeof again, "%s-by5", label);
    head[1] = 3;
    fuzz_write(target, again, head, 2, b->data, b->len);
}

enum { FUZZ_KEEP_SERVER = 1, FUZZ_KEEP_CLIENT = 2 };

/* One connection, client variant `cv` (given `name`, or its own) against server variant `sv`. */
static void fuzz_pair(const char *label, int sv, int cv, const char *name, int keep, ktls_ticket **ticket_out,
                      ktls_ticket *resume)
{
    int32_t err;
    fuzz_rng_reset(FUZZ_SERVER, (uint32_t)sv);
    fuzz_rng_reset(FUZZ_CLIENT, (uint32_t)cv);
    fuzz_rng_party(FUZZ_SERVER);
    ktls_session *server = ktls_session_new(fuzz_server_config(sv), NULL, &err);
    if (server == NULL) { fprintf(stderr, "seeds: %s: no server session: %d\n", label, (int)err); exit(1); }
    if (fuzz_server_keylog(sv)) ktls_session_keylog(server);
    fuzz_rng_party(FUZZ_CLIENT);
    ktls_session *client = ktls_session_new(fuzz_client_config(cv), name != NULL ? name : fuzz_client_name(cv), &err);
    if (client == NULL) { fprintf(stderr, "seeds: %s: no client session: %d\n", label, (int)err); exit(1); }
    if (fuzz_client_keylog(cv)) ktls_session_keylog(client);
    if (resume != NULL && ktls_session_resume_with(client, resume) != 0) {
        fprintf(stderr, "seeds: %s: the ticket was refused\n", label);
        exit(1);
    }
    fuzz_bytes to_server = { 0 }, to_client = { 0 };
    fuzz_wire c2s = { server, &to_server }, s2c = { client, &to_client };
    fuzz_side cs = { .s = client, .client = 1 }, ss = { .s = server, .client = 0 };
    int idle = 0;
    for (int turn = 0; turn < 64 && idle < 2; turn++) {
        fuzz_rng_party(FUZZ_CLIENT);
        fuzz_step(&cs, fuzz_carry, &c2s);
        fuzz_rng_party(FUZZ_SERVER);
        fuzz_step(&ss, fuzz_carry, &s2c);
        idle = cs.progress || ss.progress ? 0 : idle + 1;
        if ((cs.closed || cs.failed) && (ss.closed || ss.failed)) break;
    }
    if (!cs.done || !ss.done || cs.failed || ss.failed || !cs.closed || !ss.closed) {
        fprintf(stderr, "seeds: %s: the connection did not complete (client done %d failed %d, server done %d failed %d)\n",
                label, cs.done, cs.failed, ss.done, ss.failed);
        exit(1);
    }
    if (resume != NULL && !ktls_resumed(server)) { fprintf(stderr, "seeds: %s: did not resume\n", label); exit(1); }
    if (ticket_out != NULL) {
        *ticket_out = ktls_ticket_take(client);
        if (*ticket_out == NULL) { fprintf(stderr, "seeds: %s: no ticket was kept\n", label); exit(1); }
    }
    if (keep & FUZZ_KEEP_SERVER) fuzz_write_stream("fuzz_server", label, sv, &to_server);
    if (keep & FUZZ_KEEP_CLIENT) fuzz_write_stream("fuzz_client", label, cv, &to_client);
    printf("seeds: %-24s client sent %5zu bytes, server sent %5zu\n", label, to_server.len, to_client.len);
    fuzz_rng_party(FUZZ_CONFIG);
    ktls_session_free(client);
    ktls_session_free(server);
    free(to_server.data);
    free(to_client.data);
}

/* A raw Mbed TLS client with its own defaults against server variant `sv`, for what ktls's client never sends: `name` as SNI
   exactly as given, every suite and group Mbed TLS has, and early data. With `keep` it leaves its ticket there. With `offer` it
   offers that ticket, made to allow early data, and sends some. */
typedef struct {
    fuzz_wire out;
    fuzz_bytes in;
    size_t taken;
} fuzz_raw;

static int fuzz_raw_send(void *ctx, const unsigned char *buf, size_t len)
{
    fuzz_carry(&((fuzz_raw *)ctx)->out, buf, len);
    return (int)len;
}

static int fuzz_raw_recv(void *ctx, unsigned char *buf, size_t len)
{
    fuzz_raw *r = ctx;
    size_t n = r->in.len - r->taken;
    if (n == 0) return MBEDTLS_ERR_SSL_WANT_READ;
    if (n > len) n = len;
    memcpy(buf, r->in.data + r->taken, n);
    r->taken += n;
    return (int)n;
}

static void fuzz_raw_take(void *ctx, const uint8_t *buf, size_t len) { fuzz_append(&((fuzz_raw *)ctx)->in, buf, len); }

static void fuzz_raw_client(const char *label, int sv, const char *name, mbedtls_ssl_session *keep, mbedtls_ssl_session *offer)
{
    static const unsigned char early[2500] = "early data";
    int32_t err;
    fuzz_rng_reset(FUZZ_SERVER, (uint32_t)sv);
    fuzz_rng_reset(FUZZ_CLIENT, 0);
    fuzz_rng_party(FUZZ_SERVER);
    ktls_session *server = ktls_session_new(fuzz_server_config(sv), NULL, &err);
    if (server == NULL) { fprintf(stderr, "seeds: %s: no server session: %d\n", label, (int)err); exit(1); }
    fuzz_rng_party(FUZZ_CLIENT);
    fuzz_bytes to_server = { 0 };
    fuzz_raw raw = { .out = { server, &to_server } };
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&ssl);
    int rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    if (offer != NULL) mbedtls_ssl_conf_early_data(&conf, MBEDTLS_SSL_EARLY_DATA_ENABLED);
    if (rc == 0) rc = mbedtls_ssl_setup(&ssl, &conf);
    if (rc == 0) rc = mbedtls_ssl_set_hostname(&ssl, name);
    mbedtls_ssl_set_bio(&ssl, &raw, fuzz_raw_send, fuzz_raw_recv, NULL);
    if (rc == 0 && offer != NULL) {
        offer->max_early_data_size = UINT32_MAX;
        offer->ticket_flags |= MBEDTLS_SSL_TLS1_3_TICKET_ALLOW_EARLY_DATA;
        rc = mbedtls_ssl_set_session(&ssl, offer);
        for (int i = 0; rc == 0 && i < 2; i++)
            rc = mbedtls_ssl_write_early_data(&ssl, early, sizeof early) == (int)sizeof early ? 0 : -1;
    }
    fuzz_side ss = { .s = server, .client = 0 };
    int done = 0, closed = 0;
    for (int turn = 0; rc == 0 && turn < 64 && !ss.closed && !ss.failed; turn++) {
        fuzz_rng_party(FUZZ_CLIENT);
        if (!done) {
            int h = mbedtls_ssl_handshake(&ssl);
            if (h == 0) { done = 1; if (mbedtls_ssl_write(&ssl, (const unsigned char *)"ping", 4) != 4) rc = -1; }
            else if (h != MBEDTLS_ERR_SSL_WANT_READ) rc = h;
        } else if (ss.wrote && !closed) {
            closed = 1;
            unsigned char got[16];
            if (keep != NULL) {   /* the first read holds the ticket, and the next one processes it */
                for (int i = 0; i < 4 && (rc = mbedtls_ssl_read(&ssl, got, sizeof got)) == MBEDTLS_ERR_SSL_WANT_READ; i++) {}
                rc = rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET ? mbedtls_ssl_get_session(&ssl, keep) : -1;
            }
            if (rc == 0) rc = mbedtls_ssl_close_notify(&ssl);
        }
        fuzz_rng_party(FUZZ_SERVER);
        fuzz_step(&ss, fuzz_raw_take, &raw);
    }
    if (rc != 0 || !ss.done || ss.failed || !ss.closed) {
        fprintf(stderr, "seeds: %s: the connection did not complete (client %d, server done %d failed %d)\n", label, rc, ss.done, ss.failed);
        exit(1);
    }
    if (offer != NULL && mbedtls_ssl_get_early_data_status(&ssl) != MBEDTLS_SSL_EARLY_DATA_STATUS_REJECTED) {
        fprintf(stderr, "seeds: %s: the early data was not rejected\n", label);
        exit(1);
    }
    fuzz_write_stream("fuzz_server", label, sv, &to_server);
    printf("seeds: %-24s client sent %5zu bytes, server sent %5zu%s\n", label, to_server.len, raw.in.len,
           ktls_resumed(server) ? ", resumed" : "");
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    fuzz_rng_party(FUZZ_CONFIG);
    ktls_session_free(server);
    free(to_server.data);
    free(raw.in.data);
}

static void fuzz_file_seed(const char *target, const char *label, uint8_t loader, const char *file)
{
    size_t n;
    unsigned char *d = fuzz_read(fuzz_cert(file), &n);
    fuzz_write(target, label, &loader, loader == 0xFF ? 0 : 1, d, n);
    free(d);
}

static void fuzz_framed_seed(const char *label, uint8_t loader, const char *cert, const char *pw, const char *key)
{
    size_t cn, kn, pn = pw != NULL ? strlen(pw) : 0;
    unsigned char *c = fuzz_read(fuzz_cert(cert), &cn);
    unsigned char *k = fuzz_read(fuzz_cert(key), &kn);
    fuzz_bytes b = { 0 };
    uint8_t head[3] = { loader, (uint8_t)(cn >> 8), (uint8_t)cn };
    if (cn > 0xFFFF) abort();
    fuzz_append(&b, head, 3);
    fuzz_append(&b, c, cn);
    uint8_t p = (uint8_t)pn;
    fuzz_append(&b, &p, 1);
    if (pn > 0) fuzz_append(&b, (const uint8_t *)pw, pn);
    fuzz_append(&b, k, kn);
    fuzz_write("fuzz_load", label, NULL, 0, b.data, b.len);
    free(b.data);
    free(c);
    free(k);
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: seeds OUT_DIR\n"); return 2; }
    fuzz_out = argv[1];
    fuzz_mkdir(fuzz_out);
    setvbuf(stdout, NULL, _IOLBF, 0);
    fuzz_init();
    /* Every configuration first, as the targets build theirs: each holds its keys for life. */
    for (int v = 0; v < FUZZ_SERVER_VARIANTS; v++) fuzz_server_config(v);
    for (int v = 0; v < FUZZ_CLIENT_VARIANTS; v++) fuzz_client_config(v);
    size_t baseline_slots = fuzz_slots();

    /* Each client variant against a plain server, both sides kept. */
    fuzz_pair("s0-c0", 0, 0, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c1-ip", 0, 1, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c2-chain", 0, 2, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c3-wrongname", 0, 3, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c4-crl", 0, 4, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c5-tls12", 0, 5, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c8-noverify", 0, 8, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c10-ip-tls12", 0, 10, NULL, FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c11-ipv6-tls12", 0, 11, NULL, FUZZ_KEEP_CLIENT, NULL, NULL);

    /* Tickets: a full handshake, then a resumption with the ticket it left. */
    ktls_ticket *ticket = NULL;
    fuzz_pair("s1-c6-tickets", 1, 6, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, &ticket, NULL);
    fuzz_pair("s1-c6-resume", 1, 6, NULL, FUZZ_KEEP_SERVER, NULL, ticket);
    ktls_ticket_free(ticket);

    /* The server's choice among its identities, by SNI (Chain mode, so any served certificate verifies). */
    static const char *const names[] = { "other.test", "a.wild.test", "b.wild.test", "cn-only.test", "unknown.test",
                                         "LOCALHOST" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        char label[64];
        snprintf(label, sizeof label, "s1-sni-%s", names[i]);
        fuzz_pair(label, 1, 3, names[i], FUZZ_KEEP_SERVER, NULL, NULL);
    }

    fuzz_raw_client("s1-raw-sni-dot", 1, "localhost.", NULL, NULL);
    /* Early data, which a server skips: with its own ticket, with another server's, and after a HelloRetryRequest. */
    mbedtls_ssl_session early;
    mbedtls_ssl_session_init(&early);
    fuzz_raw_client("s1-raw-ticket", 1, "localhost", &early, NULL);
    fuzz_raw_client("s1-raw-early-own", 1, "localhost", NULL, &early);
    fuzz_raw_client("s4-raw-early", 4, "localhost", NULL, &early);
    fuzz_raw_client("s5-raw-early-retry", 5, "localhost", NULL, &early);
    mbedtls_ssl_session_free(&early);
    fuzz_pair("s1-c13-cn", 1, 13, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);

    /* Client certificates, TLS 1.3 and TLS 1.2 (where the client's Certificate is in the clear). */
    fuzz_pair("s2-c7-clientcert", 2, 7, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s2-c9-clientcert-tls12", 2, 9, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    /* TLS 1.2 on both sides, with a server that declines to issue a TLS 1.2 ticket. */
    fuzz_pair("s3-c5-tls12", 3, 5, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    /* An ECDSA server that asks for a certificate and is sent none, with key logging. */
    fuzz_pair("s4-c8-ec-ask", 4, 8, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    /* Narrowed lists: a HelloRetryRequest for a group the client offered no share of, and a client with one group. */
    fuzz_pair("s5-c0-retry", 5, 0, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s5-c6-retry-tickets", 5, 6, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s0-c12-narrow", 0, 12, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_pair("s6-c14-ica-tls12", 6, 14, NULL, FUZZ_KEEP_SERVER | FUZZ_KEEP_CLIENT, NULL, NULL);
    fuzz_check_slots(baseline_slots, "seeds");

    static const char *const certs[] = { "ca.crt", "ca.der", "client.der", "server.crt", "server-ec.crt", "sni-cn.crt",
                                         "sni-wild.crt", "cn-ip.crt", "expired.crt", "eku-ca.der", "server-sha1.crt", "ica-nc.crt", "ica-nc-critical.crt",
                                         "server-sha224.crt", "server-sha384.crt" };
    for (size_t i = 0; i < sizeof certs / sizeof certs[0]; i++) fuzz_file_seed("fuzz_cert", certs[i], 0xFF, certs[i]);
    fuzz_file_seed("fuzz_load", "trust-pem", 0, "ca.crt");
    fuzz_file_seed("fuzz_load", "trust-der", 0, "ca.der");
    fuzz_file_seed("fuzz_load", "crl-revoked", 1, "revoked.crl");
    fuzz_file_seed("fuzz_load", "crl-other", 1, "other-ca.crl");
    fuzz_framed_seed("identity-pem", 2, "server.crt", NULL, "server.key");
    fuzz_framed_seed("identity-pem-ec", 2, "server-ec.crt", NULL, "server-ec.key");
    fuzz_framed_seed("identity-pkcs8-pw", 2, "client.crt", "kama-tls test key pw", "client-pkcs8.key");
    fuzz_framed_seed("identity-trad-pw", 2, "client.crt", "kama-tls test key pw", "client-trad.key");
    fuzz_framed_seed("chain-key-der", 3, "client.der", NULL, "client-key.der");
    fuzz_framed_seed("chain-key-mismatch", 3, "client.crt", NULL, "mismatch.key");
    fuzz_file_seed("fuzz_load", "trust-file", 4, "ca.crt");
    fuzz_file_seed("fuzz_load", "crl-file", 5, "revoked.crl");
    fuzz_framed_seed("identity-files", 6, "server.crt", NULL, "server.key");
    fuzz_framed_seed("identity-files-pw", 6, "client.crt", "kama-tls test key pw", "client-pkcs8.key");
    printf("seeds: OK\n");
    return 0;
}
