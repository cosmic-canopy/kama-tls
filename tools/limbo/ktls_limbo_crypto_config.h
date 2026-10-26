/* The x509-limbo harness's TF-PSA-Crypto configuration: this package's own (csrc/ktls_crypto_user_config.h), plus
   the one delta the harness needs. tools/build-c.sh passes this file as TF_PSA_CRYPTO_USER_CONFIG_FILE. Nothing
   here ships. */
#ifndef KTLS_LIMBO_CRYPTO_CONFIG_H
#define KTLS_LIMBO_CRYPTO_CONFIG_H

#include "ktls_crypto_user_config.h"

/* Each testcase names its own validation time, and X.509 verification reads the clock once, through mbedtls_time
   (x509_crt.c:2506-2510). This makes mbedtls_time a pointer that mbedtls_platform_set_time sets (platform.c:223-244).
   It starts as `time` (mbedtls/platform.h:80-81). */
#define MBEDTLS_PLATFORM_TIME_ALT

#endif /* KTLS_LIMBO_CRYPTO_CONFIG_H */
