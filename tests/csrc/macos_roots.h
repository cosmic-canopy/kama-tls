#ifndef KTLS_TEST_MACOS_ROOTS_H
#define KTLS_TEST_MACOS_ROOTS_H
#include <stddef.h>
#include <stdint.h>

/* The trust settings one domain gives a certificate. Each but the first two is one dictionary, or the two in its name. */
#define KTLS_TEST_MAC_NONE          0   /* the domain has no settings for it */
#define KTLS_TEST_MAC_ALWAYS        1   /* an empty array: "always trust" */
#define KTLS_TEST_MAC_TRUST         2   /* trusted for every policy */
#define KTLS_TEST_MAC_DENY          3   /* denied for every policy */
#define KTLS_TEST_MAC_UNSPECIFIED   4   /* neither trusted nor denied */
#define KTLS_TEST_MAC_AS_ROOT       5   /* trusted as if it were a root */
#define KTLS_TEST_MAC_TLS_DEFAULT   6   /* the TLS policy, and no result, which means trusted */
#define KTLS_TEST_MAC_TLS_DENY      7   /* the TLS policy, denied */
#define KTLS_TEST_MAC_CLIENT_TRUST  8   /* the policy for TLS clients' certificates, trusted */
#define KTLS_TEST_MAC_NAMED_CLIENT  9   /* the TLS policy, under the name the settings file has for clients, trusted */
#define KTLS_TEST_MAC_MAIL_TRUST    10  /* the mail policy, trusted */
#define KTLS_TEST_MAC_MAIL_DENY     11  /* the mail policy, denied */
#define KTLS_TEST_MAC_HOST_TRUST    12  /* the TLS policy for one host, trusted */
#define KTLS_TEST_MAC_HOST_DENY     13  /* the TLS policy for one host, denied */
#define KTLS_TEST_MAC_APP_TRUST     14  /* one application, trusted */
#define KTLS_TEST_MAC_ENCRYPT_TRUST 15  /* a key usage without certificate signing, trusted */
#define KTLS_TEST_MAC_SIGN_TRUST    16  /* the key usage of certificate signing, trusted */
#define KTLS_TEST_MAC_ANY_USE_TRUST 17  /* every key usage, trusted */
#define KTLS_TEST_MAC_TRUST_DENY    18  /* the TLS policy trusted, then denied */
#define KTLS_TEST_MAC_MAIL_THEN_TLS 19  /* the mail policy denied, then the TLS policy trusted */

/* Whether the macOS root import (ktls_mac_root_kept) keeps the DER certificate `der`, whose settings in the user's, the
   administrator's and the system's domain are made in memory: 1 kept, 0 skipped, and -100 when it is no certificate. */
int32_t ktls_test_mac_verdict(const uint8_t *der, size_t len, int32_t user, int32_t admin, int32_t system);

/* How many certificates the system's own domain has settings for, when the user and the administrator have none; -1 when either
   has some, and -2 when the settings cannot be read. Reads this machine's settings, and changes nothing. */
int32_t ktls_test_mac_system_roots(void);

#endif
