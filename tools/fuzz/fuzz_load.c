/* fuzz_load — the loaders a configuration takes its trust, revocation and identity from, on bytes and through files
   (THREAT_MODEL attacker 4). Each input gets a fresh configuration, which then counts its trust, is asked for a
   session, and is released, so an error path that leaks memory or a PSA key shows.

   Input: [loader][bytes]:
     0 trustPem    1 revocationPem    2 identityPem    3 certificateChain then privateKey
     4 trustFile   5 revocationFile   6 identityFiles
   2, 3 and 6 frame their bytes as [u16 big-endian certificate length][certificate][u8 password length][password][key].
   The file loaders read a memfd through /proc/self/fd, so ktls_load_file runs without touching the disk. Linux only. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ktls_fuzz.h"

static size_t fuzz_baseline;
static int fuzz_fd[2];
static char fuzz_path[2][64];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_init();
    for (int i = 0; i < 2; i++) {
        fuzz_fd[i] = memfd_create("ktls-fuzz-load", 0);
        if (fuzz_fd[i] < 0) { perror("fuzz_load: memfd_create"); exit(2); }
        snprintf(fuzz_path[i], sizeof fuzz_path[i], "/proc/self/fd/%d", fuzz_fd[i]);
    }
    fuzz_baseline = fuzz_slots();
    return 0;
}

static void fuzz_put(int i, const uint8_t *d, size_t n)
{
    if (ftruncate(fuzz_fd[i], 0) != 0) abort();
    for (size_t off = 0; off < n;) {
        ssize_t w = pwrite(fuzz_fd[i], d + off, n - off, (off_t)off);
        if (w <= 0) abort();
        off += (size_t)w;
    }
}

typedef struct {
    const uint8_t *cert, *pw, *key;
    size_t cert_len, pw_len, key_len;
} fuzz_frame;

static int fuzz_unframe(const uint8_t *d, size_t n, fuzz_frame *f)
{
    if (n < 2) return -1;
    f->cert_len = (size_t)d[0] << 8 | d[1];
    d += 2;
    n -= 2;
    if (f->cert_len > n) return -1;
    f->cert = d;
    d += f->cert_len;
    n -= f->cert_len;
    if (n < 1) return -1;
    f->pw_len = d[0];
    d++;
    n--;
    if (f->pw_len > n) return -1;
    f->pw = d;
    f->key = d + f->pw_len;
    f->key_len = n - f->pw_len;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    int which = data[0] % 7;
    data++;
    size--;
    int server = which == 2 || which == 3 || which == 6;
    ktls_config *c = ktls_config_new(server);
    if (c == NULL) abort();
    fuzz_frame f;
    char pw[256];
    switch (which) {
        case 0: (void)ktls_config_trust_pem(c, data, size); break;
        case 1: (void)ktls_config_crl_pem(c, data, size); break;
        case 2:
            if (fuzz_unframe(data, size, &f) == 0)
                (void)ktls_config_identity_pem(c, f.cert, f.cert_len, f.key, f.key_len, f.pw, f.pw_len);
            break;
        case 3:
            if (fuzz_unframe(data, size, &f) == 0 && ktls_config_certificate_chain(c, f.cert, f.cert_len) == 0)
                (void)ktls_config_private_key(c, f.key, f.key_len, f.pw, f.pw_len);
            break;
        case 4: fuzz_put(0, data, size); (void)ktls_config_trust_file(c, fuzz_path[0]); break;
        case 5: fuzz_put(0, data, size); (void)ktls_config_crl_file(c, fuzz_path[0]); break;
        default:
            if (fuzz_unframe(data, size, &f) == 0) {
                fuzz_put(0, f.cert, f.cert_len);
                fuzz_put(1, f.key, f.key_len);
                memcpy(pw, f.pw, f.pw_len);
                pw[f.pw_len] = 0;
                (void)ktls_config_identity_files(c, fuzz_path[0], fuzz_path[1], f.pw_len > 0 ? pw : NULL);
            }
            break;
    }
    (void)ktls_config_trust_count(c);
    int32_t err;
    ktls_session *s = ktls_session_new(c, server ? NULL : "localhost", &err);
    ktls_session_free(s);
    ktls_config_release(c);
    fuzz_check_slots(fuzz_baseline, "fuzz_load");
    return 0;
}
