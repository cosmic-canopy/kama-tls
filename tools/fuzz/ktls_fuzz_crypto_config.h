/* The fuzz harnesses' TF-PSA-Crypto configuration: this package's own (csrc/ktls_crypto_user_config.h), plus what
   makes a run reproducible. tools/build-c.sh passes this file as TF_PSA_CRYPTO_USER_CONFIG_FILE. Nothing here ships.

   A recorded peer flight replays past the first message only when both ends draw the same random bytes and read the
   same clock as when it was recorded: TLS 1.3 encrypts everything after the ServerHello under keys from both
   randoms and key shares. So the harness supplies both (tools/fuzz/ktls_fuzz.c). */
#ifndef KTLS_FUZZ_CRYPTO_CONFIG_H
#define KTLS_FUZZ_CRYPTO_CONFIG_H

#include "ktls_crypto_user_config.h"

/* Every random byte (the hello randoms, key shares, signatures' nonces and salts, blinding, ticket keys, CBC IVs) goes
   through psa_generate_random, which this hands to mbedtls_psa_external_get_random, a deterministic generator in the
   harness (crypto_extra.h:265-307). It belongs in this config: mbedtls_config_check_user.h:1384 refuses it in Mbed
   TLS's. The entropy module drops out by itself (crypto_adjust_config_support.h:42-44), and the builtin OS source is
   taken out too, so the build provably reads no OS entropy (crypto_config.h:1112, "Requires !EXTERNAL_RNG"). */
#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG

/* A fixed clock. A TLS 1.2 hello random starts with mbedtls_time (ssl_client.c:719-729, ssl_tls12_server.c:2014-2017),
   ticket keys rotate by it (ssl_ticket.c:113-120), and ticket ages are mbedtls_ms_time (ssl_tls13_client.c:936,
   ssl_tls13_server.c:260). mbedtls_time becomes a pointer the harness sets (platform.c:223-244); mbedtls_ms_time is a
   function the harness defines, and platform_util.c then compiles none (crypto_config.h:294). */
#define MBEDTLS_PLATFORM_TIME_ALT
#define MBEDTLS_PLATFORM_MS_TIME_ALT

#endif /* KTLS_FUZZ_CRYPTO_CONFIG_H */
