/* fuzz_server — a ktls server session fed a client's bytes: the ClientHello (SNI, ALPN, groups, PSK identities and
   binders, a ticket), the client's certificate chain, its Finished, records after the handshake, and its close.

   Input: [variant][chunk][the client's byte stream]. The variant picks one of tools/fuzz/ktls_fuzz.c's server
   configurations, and the chunk the size the stream is fed in, from {all, 1, 2, 5, 13, 100, 1000, 4096}, so
   reassembly across feeds is fuzzed too. With KTLS_FUZZ_REPLAY_CHECK set, an input whose handshake does not finish
   aborts: tools/fuzz.sh uses it to prove the recorded seeds replay to the end. */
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
    for (int v = 0; v < FUZZ_SERVER_VARIANTS; v++) fuzz_server_config(v);
    fuzz_replay = getenv("KTLS_FUZZ_REPLAY_CHECK") != NULL;
    fuzz_baseline = fuzz_slots();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    int v = data[0] % FUZZ_SERVER_VARIANTS;
    size_t chunk = fuzz_chunks[data[1] % 8];
    data += 2;
    size -= 2;
    fuzz_rng_reset(FUZZ_SERVER, (uint32_t)v);
    fuzz_rng_party(FUZZ_SERVER);
    int32_t err;
    ktls_session *s = ktls_session_new(fuzz_server_config(v), NULL, &err);
    if (s == NULL) { fprintf(stderr, "fuzz_server: no session: %d\n", (int)err); abort(); }
    if (fuzz_server_keylog(v)) ktls_session_keylog(s);
    fuzz_side side = { .s = s, .client = 0 };
    size_t at = 0;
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
    if (fuzz_replay && !side.done) { fprintf(stderr, "fuzz_server: the handshake did not finish\n"); abort(); }
    ktls_session_free(s);
    fuzz_rng_party(FUZZ_CONFIG);
    fuzz_check_slots(fuzz_baseline, "fuzz_server");
    return 0;
}
