/* The staging buffer of csrc/ktls.c (ktls_buffer), which is static there: so this file includes ktls.c, and is never linked
   with another copy. Built and run by tools/unit.sh, under AddressSanitizer and UndefinedBehaviorSanitizer.

     buffer_test             every case
     buffer_test NAME...     the named ones

   The allocator calls in ktls.c go through the functions below, so a case can see what a block holds as it is freed
   (SECURITY_AUDIT.md S-1), make an allocation fail, and ask for sizes no machine has (S-2). */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_BLOCKS 64
static struct { void *p; size_t n; } unit_blocks[UNIT_BLOCKS];
static int unit_dirty;      /* blocks freed with a byte that was not zero */
static int unit_refuse;     /* the next allocations fail */

static void *unit_malloc(size_t n)
{
    if (unit_refuse || n > ((size_t)1 << 30)) return NULL;
    void *p = malloc(n);
    if (p == NULL) return NULL;
    memset(p, 0xA5, n);     /* so a block that nobody wiped shows it */
    for (int i = 0; i < UNIT_BLOCKS; i++) {
        if (unit_blocks[i].p == NULL) { unit_blocks[i].p = p; unit_blocks[i].n = n; return p; }
    }
    fprintf(stderr, "buffer_test: more than %d live blocks\n", UNIT_BLOCKS);
    abort();
}

static void *unit_calloc(size_t count, size_t size)
{
    void *p = unit_malloc(count * size);
    if (p != NULL) memset(p, 0, count * size);
    return p;
}

static size_t unit_size(const void *p)
{
    for (int i = 0; i < UNIT_BLOCKS; i++) if (unit_blocks[i].p == p) return unit_blocks[i].n;
    return 0;
}

static void unit_free(void *p)
{
    if (p == NULL) return;
    for (int i = 0; i < UNIT_BLOCKS; i++) {
        if (unit_blocks[i].p != p) continue;
        for (size_t k = 0; k < unit_blocks[i].n; k++) if (((unsigned char *)p)[k] != 0) { unit_dirty++; break; }
        unit_blocks[i].p = NULL;
    }
    free(p);
}

/* What realloc does when it moves a block: the old one is freed as it is. */
__attribute__((unused)) static void *unit_realloc(void *p, size_t n)
{
    void *grown = unit_malloc(n);
    if (grown == NULL) return NULL;
    size_t old = p != NULL ? unit_size(p) : 0;
    if (old > 0) memcpy(grown, p, old < n ? old : n);
    unit_free(p);
    return grown;
}

#define malloc(n) unit_malloc(n)
#define calloc(c, n) unit_calloc(c, n)
#define realloc(p, n) unit_realloc(p, n)
#define free(p) unit_free(p)
#include "../../csrc/ktls.c"
#undef malloc
#undef calloc
#undef realloc
#undef free

static const char *unit_case;
static int unit_failed;

static void unit_check(int ok, const char *what)
{
    if (ok) return;
    printf("  FAIL %s: %s\n", unit_case, what);
    unit_failed++;
}

/* A length that does not end is the failure S-2 describes, so every case runs against a clock. */
static void unit_alarm(int sig)
{
    (void)sig;
    static const char said[] = "  FAIL a case did not end\n";
    if (write(1, said, sizeof said - 1) < 0) { /* nothing left to say it with */ }
    _exit(1);
}

static uint8_t unit_byte(size_t i) { return (uint8_t)(i * 31 + 7); }

static int unit_append(ktls_buffer *b, size_t from, size_t n)
{
    uint8_t *src = malloc(n);
    if (src == NULL) abort();
    for (size_t i = 0; i < n; i++) src[i] = unit_byte(from + i);
    int rc = ktls_buffer_append(b, src, n);
    free(src);
    return rc;
}

static int unit_holds(const ktls_buffer *b, size_t from, size_t n)
{
    if (b->end - b->start != n) return 0;
    for (size_t i = 0; i < n; i++) if (b->data[b->start + i] != unit_byte(from + i)) return 0;
    return 1;
}

/* One whole record, the most TlsStream feeds at a time, fits what a buffer starts at. */
static void record_fits(void)
{
    ktls_buffer b = {0};
    unit_check(unit_append(&b, 0, 100) == 0, "a small append");
    size_t first = b.cap;
    unit_check(first >= MBEDTLS_SSL_OUT_BUFFER_LEN && first >= MBEDTLS_SSL_IN_BUFFER_LEN, "it starts at a whole record");
    b.start = b.end = 0;
    unit_check(unit_append(&b, 0, 17408) == 0 && b.cap == first, "a chunk from the transport does not grow it");
    ktls_buffer_free(&b);
    unit_check(b.data == NULL && b.cap == 0 && b.start == 0 && b.end == 0, "freeing it leaves nothing");
}

/* What is in the buffer survives making room, by moving it down and by growing. */
static void contents_survive(void)
{
    ktls_buffer b = {0};
    unit_append(&b, 0, 16000);
    b.start = 15000;                                     /* read; 1000 are left */
    size_t cap = b.cap;
    unit_check(unit_append(&b, 16000, 9000) == 0, "an append that needs the room already read");
    unit_check(b.cap == cap && unit_holds(&b, 15000, 10000), "moved down, in order, with no growth");
    b.start += 500;
    unit_check(unit_append(&b, 25000, 40000) == 0, "an append that has to grow");
    unit_check(b.start == 0 && b.cap >= 49500 && unit_holds(&b, 15500, 49500), "grown, in order");
    ktls_buffer_free(&b);
}

/* S-1: the block a growing buffer leaves is wiped, and so is the last one. */
static void growth_wipes(void)
{
    ktls_buffer b = {0};
    unit_dirty = 0;
    for (size_t n = 0; n < 100000; n += 1000) unit_append(&b, n, 1000);
    unit_check(unit_holds(&b, 0, 100000), "100 appends, in order");
    unit_check(unit_dirty == 0, "every block it grew out of was wiped before it was freed");
    unit_dirty = 0;
    ktls_buffer_free(&b);
    unit_check(unit_dirty == 0, "the last block was wiped before it was freed");
}

/* A session's key-log lines are secrets: once taken, not even an empty block is left. */
static void keylog_leaves_nothing(void)
{
    static ktls_session s;
    uint8_t out[600];
    unit_dirty = 0;
    unit_append(&s.keylog, 0, 1000);
    unit_check(ktls_keylog_take(&s, out, 600) == 600 && s.keylog.end - s.keylog.start == 400, "the first 600 bytes");
    unit_check(ktls_keylog_take(&s, out, 600) == 400 && ktls_keylog_pending(&s) == 0, "then the rest");
    unit_check(s.keylog.data == NULL && s.keylog.cap == 0, "and the block is freed");
    unit_check(unit_dirty == 0, "wiped");
    ktls_buffer_free(&s.keylog);
}

/* S-2: a total that does not fit a size_t. The buffer only claims to hold that much; nothing may touch its data. */
static void total_overflows(void)
{
    uint8_t few[8] = {0};
    ktls_buffer b = { few, 0, SIZE_MAX - 4, SIZE_MAX - 4 };
    unit_check(ktls_buffer_append(&b, few, 8) == -1, "refused");
    unit_check(b.data == few && b.start == 0 && b.end == SIZE_MAX - 4 && b.cap == SIZE_MAX - 4, "and left as it was");
    ktls_buffer empty = {0};
    unit_check(ktls_buffer_append(&empty, few, SIZE_MAX) == -1, "a length no block can have is refused");
    unit_check(empty.data == NULL && empty.cap == 0 && empty.end == 0, "and nothing was allocated");
}

/* S-2: a total that fits, whose capacity cannot double. This is the loop that never ended. */
static void doubling_overflows(void)
{
    uint8_t few[8] = {0};
    size_t half = SIZE_MAX / 2 + 2;
    ktls_buffer b = { few, 0, half, half };
    unit_check(ktls_buffer_append(&b, few, 1) == -1, "refused");
    unit_check(b.data == few && b.end == half && b.cap == half, "and left as it was");
}

/* Out of memory is an answer, and what was buffered is still there. */
static void no_memory(void)
{
    ktls_buffer b = {0};
    uint8_t one = 1;
    unit_refuse = 1;
    unit_check(ktls_buffer_append(&b, &one, 1) == -1 && b.data == NULL, "the first block");
    unit_refuse = 0;
    unit_append(&b, 0, 16000);
    b.start = 1000;
    uint8_t *more = calloc(1, 40000);
    if (more == NULL) abort();
    unit_refuse = 1;
    unit_check(ktls_buffer_append(&b, more, 40000) == -1, "a growth");
    unit_refuse = 0;
    free(more);
    unit_check(unit_holds(&b, 1000, 15000), "and the bytes it had are intact");
    ktls_buffer_free(&b);
}

static const struct { const char *name; void (*run)(void); } unit_cases[] = {
    { "record_fits", record_fits },
    { "contents_survive", contents_survive },
    { "growth_wipes", growth_wipes },
    { "keylog_leaves_nothing", keylog_leaves_nothing },
    { "total_overflows", total_overflows },
    { "doubling_overflows", doubling_overflows },
    { "no_memory", no_memory },
};

int main(int argc, char **argv)
{
    int ran = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGALRM, unit_alarm);
    for (size_t i = 0; i < sizeof unit_cases / sizeof *unit_cases; i++) {
        int wanted = argc < 2;
        for (int a = 1; a < argc; a++) if (strcmp(argv[a], unit_cases[i].name) == 0) wanted = 1;
        if (!wanted) continue;
        unit_case = unit_cases[i].name;
        alarm(20);
        unit_cases[i].run();
        alarm(0);
        ran++;
    }
    if (ran == 0) { fprintf(stderr, "buffer_test: no such case\n"); return 2; }
    printf("buffer_test: %d cases, %d failed\n", ran, unit_failed);
    return unit_failed != 0;
}
