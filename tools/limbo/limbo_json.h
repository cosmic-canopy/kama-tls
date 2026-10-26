/* A small JSON reader (RFC 8259) for the x509-limbo harness, and the string escaper its output needs. The input is
   the pinned limbo.json, so this aims at correct, not fast: every escape is decoded (surrogate pairs to UTF-8), and a
   duplicate key, a lone surrogate, an escaped NUL or a nesting deeper than 32 is an error. Every node and string
   lives in one arena, freed with the document. */
#ifndef LIMBO_JSON_H
#define LIMBO_JSON_H

#include <stddef.h>
#include <stdio.h>

typedef enum { JSON_NULL, JSON_FALSE, JSON_TRUE, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT } json_kind;

typedef struct json json;
struct json {
    json_kind kind;
    const char *text;     /* a string's decoded bytes, NUL-terminated; a number's lexeme */
    size_t len;
    size_t count;         /* an array's items, an object's members */
    const json **items;   /* an array's items, an object's values */
    const char **keys;    /* an object's keys, NUL-terminated (a key holding NUL is refused) */
};

typedef struct json_doc json_doc;

/* NULL on a syntax error, with the reason and byte offset in `err`. */
json_doc *json_parse(const char *text, size_t len, char *err, size_t errcap);
const json *json_root(const json_doc *doc);
void json_free(json_doc *doc);

/* NULL when `obj` is not an object or has no such key. */
const json *json_get(const json *obj, const char *key);
/* A string's text, or NULL for any other kind (so a `null` field reads as absent). */
const char *json_string(const json *v);
/* The members of an array, and 0 for any other kind. */
size_t json_count(const json *v);
const json *json_at(const json *v, size_t i);

/* Writes `s` as a JSON string, quotes included: `"` and `\` escaped, a newline as \n, and every other byte below 0x20
   and 0x7F as \u00XX. */
void json_put_string(FILE *out, const char *s, size_t len);

#endif /* LIMBO_JSON_H */
