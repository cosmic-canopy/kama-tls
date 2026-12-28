/* A raw Mbed TLS client, run against a ktls server session in memory, for ClientHellos the package's own client never
   sends: a TLS 1.3 ticket offered in a TLS 1.2 handshake, a TLS 1.2 client asking for a ticket, suites and groups that
   ktls does not have, early data, and an SNI name with a trailing dot. The client reads the server's output buffer and feeds its
   input buffer through ktls.h, as kama's TlsStream does. Built for every target (tests/kama.json). */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS   /* a session's version and ticket length */

#include <string.h>

#include <mbedtls/ssl.h>

#include "ktls.h"
#include "raw_client.h"

static int raw_send(void *ctx, const unsigned char *buf, size_t len)
{
    uint8_t *at = ktls_in_room(ctx, len);
    if (at == NULL) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    memcpy(at, buf, len);
    return ktls_in_added(ctx, len) == 0 ? (int)len : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int raw_recv(void *ctx, unsigned char *buf, size_t len)
{
    size_t n = ktls_out_pending(ctx);
    if (n == 0) return MBEDTLS_ERR_SSL_WANT_READ;
    if (n > len) n = len;
    memcpy(buf, ktls_out_data(ctx), n);
    ktls_out_consume(ctx, n);
    return (int)n;
}

static ktls_config *raw_server(const char *cert, const char *key)
{
    ktls_config *c = ktls_config_new(1);
    if (c == NULL) return NULL;
    if (ktls_config_identity_files(c, cert, key, NULL) != 0 || ktls_config_session_tickets(c, 3600) != 0) {
        ktls_config_release(c);
        return NULL;
    }
    return c;
}

/* A client configuration that verifies nothing (the server is the subject here) and allows `min` to `max`. */
static int raw_client_conf(mbedtls_ssl_config *conf, mbedtls_ssl_protocol_version min, mbedtls_ssl_protocol_version max)
{
    int rc = mbedtls_ssl_config_defaults(conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) return rc;
    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_min_tls_version(conf, min);
    mbedtls_ssl_conf_max_tls_version(conf, max);
    mbedtls_ssl_conf_session_tickets(conf, MBEDTLS_SSL_SESSION_TICKETS_ENABLED);
    return 0;
}

/* Both handshakes in turn, between `ssl` (set up, with whatever session it offers) and a new server session from `c`.
   With `keep`, the client then reads until the server's TLS 1.3 ticket has been processed and keeps it there. 1 the
   server resumed, 0 a full handshake, 2 a handshake failed, below 0 a broken fixture. */
static int32_t raw_connect(ktls_config *c, mbedtls_ssl_context *ssl, mbedtls_ssl_session *keep)
{
    int32_t err = 0;
    ktls_session *server = ktls_session_new(c, NULL, &err);
    if (server == NULL) return -1;
    mbedtls_ssl_set_bio(ssl, server, raw_send, raw_recv, NULL);
    int client_done = 0, server_done = 0, failed = 0;
    for (int turn = 0; turn < 64 && !(client_done && server_done) && !failed; turn++) {
        if (!client_done) {
            int rc = mbedtls_ssl_handshake(ssl);
            if (rc == 0) client_done = 1;
            else if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) failed = 1;
        }
        if (!server_done && !failed) {
            int32_t rc = ktls_handshake(server);
            if (rc == KTLS_OK) server_done = 1;
            else if (rc != KTLS_WANT_READ) failed = 1;
        }
    }
    int32_t result = failed ? 2 : (client_done && server_done) ? ktls_resumed(server) : -2;
    if (keep != NULL && (result == 0 || result == 1)) {
        result = -3;
        unsigned char buf[16];
        for (int i = 0; i < 8 && result == -3; i++) {
            int rc = mbedtls_ssl_read(ssl, buf, sizeof buf);
            if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) result = mbedtls_ssl_get_session(ssl, keep) == 0 ? 0 : -4;
            else if (rc != MBEDTLS_ERR_SSL_WANT_READ) result = -5;
        }
    }
    ktls_session_free(server);
    return result;
}

int32_t ktls_test_raw_resume(const char *cert, const char *key, int32_t which)
{
    ktls_config *c = raw_server(cert, key);
    if (c == NULL) return -10;
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_session ticket;
    mbedtls_ssl_session_init(&ticket);
    mbedtls_ssl_context first, second;
    mbedtls_ssl_init(&first);
    mbedtls_ssl_init(&second);
    int32_t result = -11;
    if (raw_client_conf(&conf, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERSION_TLS1_3) == 0 &&
        mbedtls_ssl_setup(&first, &conf) == 0 && mbedtls_ssl_set_hostname(&first, "localhost") == 0) {
        result = raw_connect(c, &first, &ticket);
        if (result == 0 && ticket.tls_version != MBEDTLS_SSL_VERSION_TLS1_3) result = -12;
    }
    if (result == 0) {
        result = -13;
        if (mbedtls_ssl_setup(&second, &conf) == 0 && mbedtls_ssl_set_hostname(&second, "localhost") == 0 &&
            mbedtls_ssl_set_session(&second, &ticket) == 0) {
            /* The ClientHello takes its version from the session offered (ssl_client.c), so this sends the TLS 1.3
               ticket in a TLS 1.2 ClientHello's session_ticket extension. */
            if (which == KTLS_TEST_RAW_AS_TLS12) second.session_negotiate->tls_version = MBEDTLS_SSL_VERSION_TLS1_2;
            result = raw_connect(c, &second, NULL);
        }
    }
    mbedtls_ssl_free(&second);
    mbedtls_ssl_free(&first);
    mbedtls_ssl_session_free(&ticket);
    mbedtls_ssl_config_free(&conf);
    ktls_config_release(c);
    return result;
}

/* The second connection of ktls_test_raw_early_data. */
static int32_t raw_early(ktls_config *c, mbedtls_ssl_context *ssl, size_t amount)
{
    static const unsigned char early[4096] = "early data, which the server must never read";
    int32_t err = 0, result = -21;
    ktls_session *server = ktls_session_new(c, NULL, &err);
    if (server == NULL) return -20;
    mbedtls_ssl_set_bio(ssl, server, raw_send, raw_recv, NULL);
    for (size_t sent = 0; sent < amount;) {
        size_t n = amount - sent < sizeof early ? amount - sent : sizeof early;
        int rc = mbedtls_ssl_write_early_data(ssl, early, n);
        if (rc <= 0) goto done;
        sent += (size_t)rc;
    }
    int client_done = 0, server_done = 0;
    result = -22;
    for (int turn = 0; turn < 64 && !(client_done && server_done); turn++) {
        if (!server_done) {
            int32_t rc = ktls_handshake(server);
            if (rc == KTLS_OK) server_done = 1;
            else if (rc != KTLS_WANT_READ) { result = 2; goto done; }
        }
        if (!client_done) {
            int rc = mbedtls_ssl_handshake(ssl);
            if (rc == 0) client_done = 1;
            else if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) { result = 2; goto done; }
        }
    }
    if (!(client_done && server_done)) goto done;
    uint8_t got[64];
    if (mbedtls_ssl_write(ssl, (const unsigned char *)"after", 5) != 5) goto done;
    int32_t n = ktls_read(server, got, sizeof got);
    if (n != 5 || memcmp(got, "after", 5) != 0 || ktls_read(server, got, sizeof got) != KTLS_WANT_READ) result = 3;
    else if (mbedtls_ssl_get_early_data_status(ssl) != MBEDTLS_SSL_EARLY_DATA_STATUS_REJECTED) result = 4;
    else result = ktls_resumed(server);
done:
    ktls_session_free(server);
    return result;
}

int32_t ktls_test_raw_early_data(const char *cert, const char *key, int32_t which, size_t amount)
{
    static const uint16_t retry[] = { MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 };   /* no client here sends a share for it first */
    ktls_config *c = raw_server(cert, key), *other = raw_server(cert, key);
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_session ticket;
    mbedtls_ssl_session_init(&ticket);
    mbedtls_ssl_context first, second;
    mbedtls_ssl_init(&first);
    mbedtls_ssl_init(&second);
    int32_t result = -11;
    if (c != NULL && other != NULL && (which != KTLS_TEST_EARLY_RETRY || ktls_config_groups(other, retry, 1) == 0) &&
        raw_client_conf(&conf, MBEDTLS_SSL_VERSION_TLS1_3, MBEDTLS_SSL_VERSION_TLS1_3) == 0 &&
        mbedtls_ssl_setup(&first, &conf) == 0 && mbedtls_ssl_set_hostname(&first, "localhost") == 0) {
        mbedtls_ssl_conf_early_data(&conf, MBEDTLS_SSL_EARLY_DATA_ENABLED);
        result = raw_connect(c, &first, &ticket);
    }
    if (result == 0) {
        result = -13;
        if (ticket.max_early_data_size != 0 || (ticket.ticket_flags & MBEDTLS_SSL_TLS1_3_TICKET_ALLOW_EARLY_DATA) != 0) {
            result = -14;   /* a ktls server's ticket allows none, and this one does */
        } else {
            ticket.max_early_data_size = UINT32_MAX;
            ticket.ticket_flags |= MBEDTLS_SSL_TLS1_3_TICKET_ALLOW_EARLY_DATA;
            if (mbedtls_ssl_setup(&second, &conf) == 0 && mbedtls_ssl_set_hostname(&second, "localhost") == 0 &&
                mbedtls_ssl_set_session(&second, &ticket) == 0) {
                result = raw_early(which == KTLS_TEST_EARLY_OWN ? c : other, &second, amount);
            }
        }
    }
    mbedtls_ssl_free(&second);
    mbedtls_ssl_free(&first);
    mbedtls_ssl_session_free(&ticket);
    mbedtls_ssl_config_free(&conf);
    ktls_config_release(other);
    ktls_config_release(c);
    return result;
}

int32_t ktls_test_raw_tls12_ticket(const char *cert, const char *key)
{
    ktls_config *c = raw_server(cert, key);
    if (c == NULL) return -10;
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_session got;
    mbedtls_ssl_session_init(&got);
    int32_t result = -11;
    if (raw_client_conf(&conf, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERSION_TLS1_2) == 0 &&
        mbedtls_ssl_setup(&ssl, &conf) == 0 && mbedtls_ssl_set_hostname(&ssl, "localhost") == 0) {
        result = raw_connect(c, &ssl, NULL);
        if (result == 0) result = mbedtls_ssl_get_session(&ssl, &got) == 0 ? (int32_t)got.ticket_len : -12;
        else result = -14;
    }
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    ktls_config_release(c);
    return result;
}

int32_t ktls_test_raw_offer(const char *cert, const char *key, int32_t tls13, const uint16_t *suites, size_t n, int32_t group)
{
    int list[16];
    uint16_t groups[2] = { (uint16_t)group, MBEDTLS_SSL_IANA_TLS_GROUP_NONE };
    if (n >= sizeof list / sizeof list[0]) return -10;
    for (size_t i = 0; i < n; i++) list[i] = suites[i];
    list[n] = 0;
    mbedtls_ssl_protocol_version version = tls13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2;
    ktls_config *c = raw_server(cert, key);
    if (c == NULL) return -10;
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    int32_t result = -11;
    if (raw_client_conf(&conf, version, version) == 0) {
        if (n > 0) mbedtls_ssl_conf_ciphersuites(&conf, list);
        if (group != 0) mbedtls_ssl_conf_groups(&conf, groups);
        if (mbedtls_ssl_setup(&ssl, &conf) == 0 && mbedtls_ssl_set_hostname(&ssl, "localhost") == 0) {
            result = raw_connect(c, &ssl, NULL);
            if (result == 0) result = mbedtls_ssl_get_ciphersuite_id_from_ssl(&ssl);
            else if (result == 2) result = 0;
        }
    }
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    ktls_config_release(c);
    return result;
}

int32_t ktls_test_raw_refusals(void)
{
    static const uint16_t cbc[] = { MBEDTLS_TLS1_3_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA };
    static const uint16_t ccm8[] = { MBEDTLS_TLS1_3_AES_128_CCM_8_SHA256 };
    static const uint16_t ffdhe[] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048 };
    static const uint16_t brainpool[] = { MBEDTLS_SSL_IANA_TLS_GROUP_BP256R1 };
    static const uint16_t sha1[] = { MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256, 0x0201 };   /* rsa_pkcs1_sha1 */
    static const uint16_t zero[] = { 0 };
    ktls_config *c = ktls_config_new(0);
    if (c == NULL) return -1;
    int32_t wrong = 0;
    if (ktls_config_suites(c, cbc, 2) != KTLS_ERR_INPUT) wrong |= 1;
    if (ktls_config_suites(c, ccm8, 1) != KTLS_ERR_INPUT) wrong |= 2;
    if (ktls_config_groups(c, ffdhe, 2) != KTLS_ERR_INPUT) wrong |= 4;
    if (ktls_config_groups(c, brainpool, 1) != KTLS_ERR_INPUT) wrong |= 8;
    if (ktls_config_sig_algs(c, sha1, 2) != KTLS_ERR_INPUT) wrong |= 16;
    if (ktls_config_suites(c, zero, 1) != KTLS_ERR_INPUT || ktls_config_groups(c, zero, 1) != KTLS_ERR_INPUT ||
        ktls_config_sig_algs(c, zero, 1) != KTLS_ERR_INPUT) wrong |= 32;
    ktls_config_release(c);
    return wrong;
}

int32_t ktls_test_raw_sni(const char *cert, const char *key, const char *cert2, const char *key2, const char *name)
{
    ktls_config *c = raw_server(cert, key);
    if (c == NULL) return -10;
    if (ktls_config_identity_files(c, cert2, key2, NULL) != 0) { ktls_config_release(c); return -10; }
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    mbedtls_x509_crt second;
    mbedtls_x509_crt_init(&second);
    int32_t result = -11;
    if (raw_client_conf(&conf, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERSION_TLS1_3) == 0 &&
        mbedtls_x509_crt_parse_file(&second, cert2) == 0 &&
        mbedtls_ssl_setup(&ssl, &conf) == 0 && mbedtls_ssl_set_hostname(&ssl, name) == 0) {
        result = raw_connect(c, &ssl, NULL);
        const mbedtls_x509_crt *served = mbedtls_ssl_get_peer_cert(&ssl);
        if (result == 0 && served == NULL) result = -12;
        else if (result == 0) result = served->raw.len == second.raw.len && memcmp(served->raw.p, second.raw.p, second.raw.len) == 0;
    }
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&second);
    ktls_config_release(c);
    return result;
}
