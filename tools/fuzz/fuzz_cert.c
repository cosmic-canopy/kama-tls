/* fuzz_cert — Certificate.parse on bytes from anywhere (THREAT_MODEL attacker 4): ktls_cert_parse, then every answer
   a certificate gives (its DER, its names, its RFC 5929 end-point hash), each through the copy-out contract. The
   input's first bytes also feed the three functions that turn numbers into words. */
#include <stdlib.h>
#include <string.h>

#include "ktls_fuzz.h"

static size_t fuzz_baseline;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init();
    fuzz_baseline = fuzz_slots();
    return 0;
}

typedef size_t (*fuzz_cert_answer)(const ktls_cert *c, uint8_t *buf, size_t cap);

static void fuzz_cert_ask(const ktls_cert *c, fuzz_cert_answer f)
{
    size_t n = f(c, NULL, 0);
    if (n == 0) return;
    if (n > 1) {
        uint8_t *shorter = malloc(n - 1);
        if (f(c, shorter, n - 1) != n) abort();
        free(shorter);
    }
    uint8_t *fits = malloc(n);
    if (f(c, fits, n) != n) abort();
    free(fits);
}

typedef size_t (*fuzz_words)(uint32_t value, uint8_t *buf, size_t cap);

static size_t fuzz_verify_words(uint32_t v, uint8_t *b, size_t cap) { return ktls_verify_text(v, b, cap); }
static size_t fuzz_error_words(uint32_t v, uint8_t *b, size_t cap) { return ktls_error_text((int32_t)v, b, cap); }
static size_t fuzz_alert_words(uint32_t v, uint8_t *b, size_t cap) { return ktls_alert_name((int32_t)(v & 0xFF), b, cap); }

static void fuzz_say(uint32_t value, fuzz_words f)
{
    size_t n = f(value, NULL, 0);
    if (n == 0) return;
    uint8_t *b = malloc(n);
    if (f(value, b, n) != n) abort();
    free(b);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size >= 4) {
        uint32_t v;
        memcpy(&v, data, 4);
        fuzz_say(v, fuzz_verify_words);
        fuzz_say(v, fuzz_error_words);
        fuzz_say(v, fuzz_alert_words);
    }
    int32_t err;
    ktls_cert *c = ktls_cert_parse(data, size, &err);
    if (c != NULL) {
        fuzz_cert_ask(c, ktls_cert_der);
        fuzz_cert_ask(c, ktls_cert_names);
        fuzz_cert_ask(c, ktls_cert_end_point);
        ktls_cert_free(c);
    }
    fuzz_check_slots(fuzz_baseline, "fuzz_cert");
    return 0;
}
