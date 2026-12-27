#ifndef KTLS_TEST_RAW_CLIENT_H
#define KTLS_TEST_RAW_CLIENT_H
#include <stddef.h>
#include <stdint.h>

/* The cases ktls_test_raw_resume runs. Each makes a fresh ktls server configuration holding `cert` and `key`, with
   session tickets on, then a raw Mbed TLS client takes a ticket from it in a full TLS 1.3 handshake and offers it back
   in a second connection. */
#define KTLS_TEST_RAW_CONTROL 0   /* offered as Mbed TLS offers it: TLS 1.3, psk_dhe_ke */
#define KTLS_TEST_RAW_AS_TLS12 1  /* the same TLS 1.3 ticket, offered in a TLS 1.2 ClientHello */

/* What the server made of the second connection: 1 it resumed, 0 a full handshake, 2 the handshake failed, and below
   0 a broken fixture (the first connection did not complete, or no ticket came). */
int32_t ktls_test_raw_resume(const char *cert, const char *key, int32_t which);

/* A raw TLS 1.2 client that asks a ktls server with tickets on for one: the length of the ticket it was sent, or below
   0 for a broken fixture. */
int32_t ktls_test_raw_tls12_ticket(const char *cert, const char *key);

/* A raw client of one version, TLS 1.3 or 1.2, offering `suites` in that order (Mbed TLS's own list when n is 0) and
   `group` alone (its own list when 0), to a default ktls server holding `cert`: the suite agreed, 0 when the handshake
   failed, or below 0 for a broken fixture. */
int32_t ktls_test_raw_offer(const char *cert, const char *key, int32_t tls13, const uint16_t *suites, size_t n, int32_t group);

/* A raw client that sends `name` as SNI exactly as given, to a ktls server holding `cert` and then `cert2`: 1 when it was
   served `cert2`, 0 when `cert`, 2 when the handshake failed, or below 0 for a broken fixture. */
int32_t ktls_test_raw_sni(const char *cert, const char *key, const char *cert2, const char *key2, const char *name);

/* Whether each narrowing setter refuses what is not on its list, a weak value beside a good one included: 0 when all do,
   else a bit for each that did not. kama's enums cannot spell these. */
int32_t ktls_test_raw_refusals(void);

#endif
