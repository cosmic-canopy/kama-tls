/* What the fuzz targets and the seed recorder share: a deterministic random generator per party, a fixed clock, the
   configurations each target can be given, a bounded pump for one end of a connection, and the probes that call
   every answer of a session. Built only with tools/fuzz/ktls_fuzz_crypto_config.h. */
#ifndef KTLS_FUZZ_H
#define KTLS_FUZZ_H

#include <stddef.h>
#include <stdint.h>

#include "ktls.h"

/* Each party draws from its own stream, so the seed recorder, which steps both ends in one process, gives each end
   exactly the bytes it gets when a target runs it alone. */
enum { FUZZ_CONFIG, FUZZ_CLIENT, FUZZ_SERVER, FUZZ_PARTIES };
void fuzz_rng_reset(int party, uint32_t variant);
void fuzz_rng_party(int party);

/* ktls_init, the clock (the test CA's notBefore plus one day), and the certificate directory ($KTLS_FUZZ_CERTS, or
   out/test-certs). Exits with a message when the certificates are missing. */
void fuzz_init(void);
const char *fuzz_cert(const char *name);   /* the path of a file in the certificate directory; a static buffer */
unsigned char *fuzz_read(const char *path, size_t *len);   /* a whole file, NUL-terminated; exits on failure */

/* The configurations, each built once and then shared by every input (a frozen configuration takes new sessions). */
#define FUZZ_SERVER_VARIANTS 7
#define FUZZ_CLIENT_VARIANTS 15
ktls_config *fuzz_server_config(int variant);
ktls_config *fuzz_client_config(int variant);
const char *fuzz_client_name(int variant);   /* the server name a client variant connects to; NULL for none */
int fuzz_client_keylog(int variant);
int fuzz_server_keylog(int variant);

/* Ciphertext from the peer, as the transport puts it into the session's memory. */
void fuzz_feed(ktls_session *s, const uint8_t *data, size_t n);

/* One end of a connection. fuzz_step drains its output into `sink`, steps the handshake, and once it is done
   exchanges "ping" and "pong" and closes, reading only while the engine takes bytes, so input bounds it. */
typedef void (*fuzz_sink)(void *ctx, const uint8_t *buf, size_t len);
typedef struct {
    ktls_session *s;
    int client;
    int done, failed, closed, wrote;
    int progress;   /* the last step moved bytes or changed state */
} fuzz_side;
void fuzz_step(fuzz_side *side, fuzz_sink sink, void *ctx);

/* Every answer a session gives, each asked for its size, then into a buffer one byte short, then into one that fits:
   the copy-out contract (ktls_copy_out). The buffers are exactly sized, so AddressSanitizer sees any overrun. */
void fuzz_probe(ktls_session *s);
void fuzz_probe_error(ktls_session *s, int32_t rc);

/* The PSA key slots in use. A slot that outlives its owner is a leak LeakSanitizer cannot see. */
size_t fuzz_slots(void);
void fuzz_check_slots(size_t before, const char *where);

#endif /* KTLS_FUZZ_H */
