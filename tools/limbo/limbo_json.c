/* See limbo_json.h. */
#include "limbo_json.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 32
#define JSON_BLOCK (1u << 20)

typedef struct json_block {
    struct json_block *next;
    size_t used, cap;
    _Alignas(16) unsigned char data[];
} json_block;

struct json_doc {
    json_block *blocks;
    const json *root;
};

typedef struct {
    const char *start, *p, *end;
    json_doc *doc;
    char *err;
    size_t errcap;
    int depth;
    int failed;
} json_parser;

static void *json_alloc(json_parser *ps, size_t n)
{
    n = (n + 15) & ~(size_t)15;
    json_block *b = ps->doc->blocks;
    if (b == NULL || b->cap - b->used < n) {
        size_t cap = n > JSON_BLOCK ? n : JSON_BLOCK;
        b = malloc(sizeof *b + cap);
        if (b == NULL) return NULL;
        b->next = ps->doc->blocks;
        b->used = 0;
        b->cap = cap;
        ps->doc->blocks = b;
    }
    void *m = b->data + b->used;
    b->used += n;
    return m;
}

static const json *json_fail(json_parser *ps, const char *why)
{
    if (!ps->failed) {
        snprintf(ps->err, ps->errcap, "%s at byte %zu", why, (size_t)(ps->p - ps->start));
        ps->failed = 1;
    }
    return NULL;
}

static void json_ws(json_parser *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) ps->p++;
}

static json *json_node(json_parser *ps, json_kind kind)
{
    json *v = json_alloc(ps, sizeof *v);
    if (v == NULL) { json_fail(ps, "out of memory"); return NULL; }
    memset(v, 0, sizeof *v);
    v->kind = kind;
    return v;
}

static int json_hex4(const char *p, uint32_t *out)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (uint32_t)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

/* Decodes the string at ps->p (just past the opening quote) into the arena. */
static const char *json_string_text(json_parser *ps, size_t *len)
{
    const char *q = ps->p;
    while (q < ps->end && *q != '"') q += (*q == '\\' && q + 1 < ps->end) ? 2 : 1;
    if (q >= ps->end) return (const char *)json_fail(ps, "unterminated string");
    /* An escape never decodes to more bytes than it takes: \uXXXX is 6 bytes for at most 3, a pair 12 for 4. */
    char *out = json_alloc(ps, (size_t)(q - ps->p) + 1);
    if (out == NULL) return (const char *)json_fail(ps, "out of memory");
    size_t n = 0;
    while (ps->p < q) {
        unsigned char c = (unsigned char)*ps->p;
        if (c < 0x20) return (const char *)json_fail(ps, "control character in a string");
        if (c != '\\') { out[n++] = (char)c; ps->p++; continue; }
        char e = ps->p[1];
        ps->p += 2;
        switch (e) {
            case '"': out[n++] = '"'; break;
            case '\\': out[n++] = '\\'; break;
            case '/': out[n++] = '/'; break;
            case 'b': out[n++] = '\b'; break;
            case 'f': out[n++] = '\f'; break;
            case 'n': out[n++] = '\n'; break;
            case 'r': out[n++] = '\r'; break;
            case 't': out[n++] = '\t'; break;
            case 'u': {
                uint32_t cp, lo;
                if (q - ps->p < 4 || json_hex4(ps->p, &cp) != 0) return (const char *)json_fail(ps, "bad \\u escape");
                ps->p += 4;
                if (cp >= 0xDC00 && cp <= 0xDFFF) return (const char *)json_fail(ps, "lone low surrogate");
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (q - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u' || json_hex4(ps->p + 2, &lo) != 0 ||
                        lo < 0xDC00 || lo > 0xDFFF)
                        return (const char *)json_fail(ps, "lone high surrogate");
                    ps->p += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                if (cp == 0) return (const char *)json_fail(ps, "escaped NUL");
                if (cp < 0x80) out[n++] = (char)cp;
                else if (cp < 0x800) { out[n++] = (char)(0xC0 | (cp >> 6)); out[n++] = (char)(0x80 | (cp & 0x3F)); }
                else if (cp < 0x10000) {
                    out[n++] = (char)(0xE0 | (cp >> 12));
                    out[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    out[n++] = (char)(0x80 | (cp & 0x3F));
                } else {
                    out[n++] = (char)(0xF0 | (cp >> 18));
                    out[n++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                    out[n++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    out[n++] = (char)(0x80 | (cp & 0x3F));
                }
                break;
            }
            default: return (const char *)json_fail(ps, "bad escape");
        }
    }
    ps->p = q + 1;
    out[n] = 0;
    *len = n;
    return out;
}

static const json *json_value(json_parser *ps);

/* The items of an array or the members of an object, gathered in a growing vector, then copied into the arena. */
static const json *json_container(json_parser *ps, int object)
{
    if (++ps->depth > JSON_MAX_DEPTH) return json_fail(ps, "nested too deeply");
    ps->p++;   /* [ or { */
    size_t n = 0, cap = 0;
    const json **items = NULL;
    const char **keys = NULL;
    json_ws(ps);
    char close = object ? '}' : ']';
    if (ps->p < ps->end && *ps->p == close) ps->p++;
    else for (;;) {
        const char *key = NULL;
        if (object) {
            json_ws(ps);
            if (ps->p >= ps->end || *ps->p != '"') { json_fail(ps, "expected a key"); goto fail; }
            ps->p++;
            size_t klen;
            key = json_string_text(ps, &klen);
            if (key == NULL) goto fail;
            if (strlen(key) != klen) { json_fail(ps, "NUL in a key"); goto fail; }
            for (size_t i = 0; i < n; i++)
                if (strcmp(keys[i], key) == 0) { json_fail(ps, "duplicate key"); goto fail; }
            json_ws(ps);
            if (ps->p >= ps->end || *ps->p != ':') { json_fail(ps, "expected ':'"); goto fail; }
            ps->p++;
        }
        const json *v = json_value(ps);
        if (v == NULL) goto fail;
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            const json **ni = realloc(items, cap * sizeof *ni);
            if (ni == NULL) { json_fail(ps, "out of memory"); goto fail; }
            items = ni;
            if (object) {
                const char **nk = realloc(keys, cap * sizeof *nk);
                if (nk == NULL) { json_fail(ps, "out of memory"); goto fail; }
                keys = nk;
            }
        }
        items[n] = v;
        if (object) keys[n] = key;
        n++;
        json_ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
        if (ps->p < ps->end && *ps->p == close) { ps->p++; break; }
        json_fail(ps, object ? "expected ',' or '}'" : "expected ',' or ']'");
        goto fail;
    }
    json *c = json_node(ps, object ? JSON_OBJECT : JSON_ARRAY);
    if (c == NULL) goto fail;
    c->count = n;
    if (n > 0) {
        const json **ci = json_alloc(ps, n * sizeof *ci);
        const char **ck = object ? json_alloc(ps, n * sizeof *ck) : NULL;
        if (ci == NULL || (object && ck == NULL)) { json_fail(ps, "out of memory"); goto fail; }
        memcpy(ci, items, n * sizeof *ci);
        if (object) memcpy(ck, keys, n * sizeof *ck);
        c->items = ci;
        c->keys = ck;
    }
    free(items);
    free(keys);
    ps->depth--;
    return c;
fail:
    free(items);
    free(keys);
    return NULL;
}

static const json *json_number(json_parser *ps)
{
    const char *s = ps->p, *p = ps->p, *e = ps->end;
    if (p < e && *p == '-') p++;
    if (p < e && *p == '0') p++;
    else if (p < e && *p >= '1' && *p <= '9') while (p < e && *p >= '0' && *p <= '9') p++;
    else return json_fail(ps, "bad number");
    if (p < e && *p == '.') {
        p++;
        if (p >= e || *p < '0' || *p > '9') return json_fail(ps, "bad number");
        while (p < e && *p >= '0' && *p <= '9') p++;
    }
    if (p < e && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < e && (*p == '+' || *p == '-')) p++;
        if (p >= e || *p < '0' || *p > '9') return json_fail(ps, "bad number");
        while (p < e && *p >= '0' && *p <= '9') p++;
    }
    json *v = json_node(ps, JSON_NUMBER);
    if (v == NULL) return NULL;
    char *t = json_alloc(ps, (size_t)(p - s) + 1);
    if (t == NULL) return json_fail(ps, "out of memory");
    memcpy(t, s, (size_t)(p - s));
    t[p - s] = 0;
    v->text = t;
    v->len = (size_t)(p - s);
    ps->p = p;
    return v;
}

static const json *json_literal(json_parser *ps, const char *word, json_kind kind)
{
    size_t n = strlen(word);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, word, n) != 0) return json_fail(ps, "unexpected token");
    ps->p += n;
    return json_node(ps, kind);
}

static const json *json_value(json_parser *ps)
{
    json_ws(ps);
    if (ps->p >= ps->end) return json_fail(ps, "unexpected end");
    switch (*ps->p) {
        case '{': return json_container(ps, 1);
        case '[': return json_container(ps, 0);
        case '"': {
            ps->p++;
            json *v = json_node(ps, JSON_STRING);
            if (v == NULL) return NULL;
            v->text = json_string_text(ps, &v->len);
            return v->text == NULL ? NULL : v;
        }
        case 't': return json_literal(ps, "true", JSON_TRUE);
        case 'f': return json_literal(ps, "false", JSON_FALSE);
        case 'n': return json_literal(ps, "null", JSON_NULL);
        default: return json_number(ps);
    }
}

json_doc *json_parse(const char *text, size_t len, char *err, size_t errcap)
{
    json_doc *doc = calloc(1, sizeof *doc);
    if (doc == NULL) { snprintf(err, errcap, "out of memory"); return NULL; }
    json_parser ps = { text, text, text + len, doc, err, errcap, 0, 0 };
    doc->root = json_value(&ps);
    if (doc->root != NULL) {
        json_ws(&ps);
        if (ps.p != ps.end) json_fail(&ps, "trailing data");
    }
    if (ps.failed) { json_free(doc); return NULL; }
    return doc;
}

const json *json_root(const json_doc *doc) { return doc->root; }

void json_free(json_doc *doc)
{
    if (doc == NULL) return;
    for (json_block *b = doc->blocks, *next; b != NULL; b = next) { next = b->next; free(b); }
    free(doc);
}

const json *json_get(const json *obj, const char *key)
{
    if (obj == NULL || obj->kind != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < obj->count; i++)
        if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
    return NULL;
}

const char *json_string(const json *v) { return v != NULL && v->kind == JSON_STRING ? v->text : NULL; }

size_t json_count(const json *v)
{
    return v != NULL && (v->kind == JSON_ARRAY || v->kind == JSON_OBJECT) ? v->count : 0;
}

const json *json_at(const json *v, size_t i) { return i < json_count(v) ? v->items[i] : NULL; }

void json_put_string(FILE *out, const char *s, size_t len)
{
    fputc('"', out);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { fputc('\\', out); fputc(c, out); }
        else if (c == '\n') fputs("\\n", out);
        else if (c < 0x20 || c == 0x7F) fprintf(out, "\\u%04x", c);
        else fputc(c, out);
    }
    fputc('"', out);
}
