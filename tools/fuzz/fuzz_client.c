/* fuzz_client — a ktls client session fed a server's bytes: the ServerHello or a HelloRetryRequest, the encrypted
   extensions (ALPN), the certificate chain (through ktls's verify callbacks, the IP path and Complete revocation
   among the variants), CertificateRequest, the Finished, NewSessionTickets and records after the handshake.

   Input: [variant][chunk][the server's byte stream], as in fuzz_server.c. Variant C6 keeps the ticket it was sent,
   and then offers it on a second session, so the PSK ClientHello is written from fuzzed ticket contents. */
#include <stdio.h>
#include <stdlib.h>

#include "ktls_fuzz.h"

static size_t fuzz_baseline;
static int fuzz_replay;
static const size_t fuzz_chunks[8] = { 0, 1, 2, 5, 13, 100, 1000, 4096 };

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init();
    for (int v = 0; v < FUZZ_CLIENT_VARIANTS; v++) fuzz_client_config(v);
    fuzz_replay = getenv("KTLS_FUZZ_REPLAY_CHECK") != NULL;
    fuzz_baseline = fuzz_slots();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    int v = data[0] % FUZZ_CLIENT_VARIANTS;
    size_t chunk = fuzz_chunks[data[1] % 8];
    data += 2;
    size -= 2;
    fuzz_rng_reset(FUZZ_CLIENT, (uint32_t)v);
    fuzz_rng_party(FUZZ_CLIENT);
    ktls_config *c = fuzz_client_config(v);
    int32_t err;
    ktls_session *s = ktls_session_new(c, fuzz_client_name(v), &err);
    if (s == NULL) { fprintf(stderr, "fuzz_client: no session: %d\n", (int)err); abort(); }
    if (fuzz_client_keylog(v)) ktls_session_keylog(s);
    fuzz_side side = { .s = s, .client = 1 };
    size_t at = 0;
    fuzz_step(&side, NULL, NULL);   /* the ClientHello, before any reply */
    do {
        size_t n = chunk == 0 || size - at < chunk ? size - at : chunk;
        if (n > 0 && ktls_feed(s, data + at, n) != 0) abort();
        at += n;
        fuzz_step(&side, NULL, NULL);
    } while (at < size);
    for (int i = 0; i < 4 && side.progress; i++) fuzz_step(&side, NULL, NULL);
    ktls_feed_eof(s);
    fuzz_step(&side, NULL, NULL);
    fuzz_probe(s);
    if (fuzz_replay && !side.done) { fprintf(stderr, "fuzz_client: the handshake did not finish\n"); abort(); }
    ktls_ticket *t = ktls_ticket_take(s);
    if (t != NULL) {
        ktls_session *again = ktls_session_new(c, fuzz_client_name(v), &err);
        if (again == NULL) abort();
        if (ktls_session_resume_with(again, t) == 0) {
            fuzz_side second = { .s = again, .client = 1 };
            fuzz_step(&second, NULL, NULL);
        }
        ktls_session_free(again);
        ktls_ticket_free(t);
    }
    ktls_session_free(s);
    fuzz_rng_party(FUZZ_CONFIG);
    fuzz_check_slots(fuzz_baseline, "fuzz_client");
    return 0;
}
