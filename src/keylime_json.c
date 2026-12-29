#include "eph_keylime.h"

#include <stdlib.h>
#include <string.h>

typedef struct { const unsigned char *data; size_t length, at, nodes; } parser_t;

void eph_keylime_json_free(eph_json_value_t *value) {
    if (!value) return;
    for (size_t i = 0; i < value->count; i++) {
        if (value->keys) free(value->keys[i]);
        eph_keylime_json_free(value->children[i]);
    }
    free(value->keys);
    free(value->children);
    free(value->text);
    free(value);
}

static void whitespace(parser_t *p) {
    while (p->at < p->length && (p->data[p->at] == ' ' || p->data[p->at] == '\t' ||
           p->data[p->at] == '\r' || p->data[p->at] == '\n')) p->at++;
}

static int hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool unicode_escape(parser_t *p, uint32_t *value) {
    if (p->length - p->at < 4) return false;
    uint32_t n = 0;
    for (size_t i = 0; i < 4; i++) {
        int digit = hex(p->data[p->at++]);
        if (digit < 0) return false;
        n = n * 16 + (unsigned)digit;
    }
    *value = n;
    return true;
}

static size_t utf8_width(const unsigned char *p, size_t n) {
    size_t width = *p >= 0xc2 && *p <= 0xdf ? 2 : *p >= 0xe0 && *p <= 0xef ? 3 :
                   *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
    if (!width || width > n) return 0;
    for (size_t i = 1; i < width; i++) if (p[i] < 0x80 || p[i] > 0xbf) return 0;
    if ((*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] >= 0xa0) ||
        (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] >= 0x90)) return 0;
    return width;
}

static char *string(parser_t *p) {
    if (p->at >= p->length || p->data[p->at++] != '"') return NULL;
    size_t end = p->at;
    while (end < p->length && p->data[end] != '"') {
        if (p->data[end] == '\\' && end + 1 < p->length) end++;
        end++;
    }
    if (end == p->length) return NULL;
    char *out = malloc(end - p->at + 1);
    if (!out) return NULL;
    size_t used = 0;
    while (p->at < p->length) {
        unsigned char c = p->data[p->at++];
        if (c == '"') { out[used] = 0; return out; }
        if (c < 0x20) break;
        if (c == '\\') {
            if (p->at == p->length) break;
            c = p->data[p->at++];
            if (c == '"' || c == '\\' || c == '/') out[used++] = (char)c;
            else if (c == 'b') out[used++] = '\b';
            else if (c == 'f') out[used++] = '\f';
            else if (c == 'n') out[used++] = '\n';
            else if (c == 'r') out[used++] = '\r';
            else if (c == 't') out[used++] = '\t';
            else if (c == 'u') {
                uint32_t code;
                if (!unicode_escape(p, &code) || !code) break;
                if (code >= 0xd800 && code <= 0xdbff) {
                    if (p->length - p->at < 6 || p->data[p->at++] != '\\' || p->data[p->at++] != 'u') break;
                    uint32_t low;
                    if (!unicode_escape(p, &low) || low < 0xdc00 || low > 0xdfff) break;
                    code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
                } else if (code >= 0xdc00 && code <= 0xdfff) break;
                if (code < 0x80) out[used++] = (char)code;
                else if (code < 0x800) { out[used++] = (char)(0xc0 | (code >> 6)); out[used++] = (char)(0x80 | (code & 63)); }
                else if (code < 0x10000) { out[used++] = (char)(0xe0 | (code >> 12)); out[used++] = (char)(0x80 | ((code >> 6) & 63)); out[used++] = (char)(0x80 | (code & 63)); }
                else { out[used++] = (char)(0xf0 | (code >> 18)); out[used++] = (char)(0x80 | ((code >> 12) & 63)); out[used++] = (char)(0x80 | ((code >> 6) & 63)); out[used++] = (char)(0x80 | (code & 63)); }
            } else break;
        } else if (c < 0x80) out[used++] = (char)c;
        else {
            size_t width = utf8_width(p->data + p->at - 1, p->length - p->at + 1);
            if (!width) break;
            memcpy(out + used, p->data + p->at - 1, width);
            used += width;
            p->at += width - 1;
        }
    }
    free(out);
    return NULL;
}

static eph_json_value_t *value(parser_t *p, unsigned int depth) {
    if (depth > 16 || ++p->nodes > 2048) return NULL;
    whitespace(p);
    if (p->at == p->length) return NULL;
    eph_json_value_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    unsigned char c = p->data[p->at];
    if (c == '"') { v->kind = EPH_JSON_STRING; v->text = string(p); if (v->text) return v; goto fail; }
    if (c == '{' || c == '[') {
        v->kind = c == '{' ? EPH_JSON_OBJECT : EPH_JSON_ARRAY;
        unsigned char close = c == '{' ? '}' : ']';
        p->at++;
        whitespace(p);
        if (p->at < p->length && p->data[p->at] == close) { p->at++; return v; }
        for (;;) {
            char *key = NULL;
            if (v->kind == EPH_JSON_OBJECT) {
                key = string(p);
                if (!key) goto fail;
                for (size_t i = 0; i < v->count; i++) if (!strcmp(v->keys[i], key)) { free(key); goto fail; }
                whitespace(p);
                if (p->at == p->length || p->data[p->at++] != ':') { free(key); goto fail; }
            }
            eph_json_value_t *child = value(p, depth + 1);
            if (!child) { free(key); goto fail; }
            eph_json_value_t **children = realloc(v->children, (v->count + 1) * sizeof(*children));
            if (!children) { free(key); eph_keylime_json_free(child); goto fail; }
            v->children = children;
            if (v->kind == EPH_JSON_OBJECT) {
                char **keys = realloc(v->keys, (v->count + 1) * sizeof(*keys));
                if (!keys) { free(key); eph_keylime_json_free(child); goto fail; }
                v->keys = keys;
                v->keys[v->count] = key;
            }
            v->children[v->count++] = child;
            whitespace(p);
            if (p->at == p->length) goto fail;
            c = p->data[p->at++];
            if (c == close) return v;
            if (c != ',') goto fail;
            whitespace(p);
        }
    }
    size_t start = p->at;
    if (c == '-' || (c >= '0' && c <= '9')) {
        v->kind = EPH_JSON_NUMBER;
        if (c == '-') { p->at++; if (p->at == p->length) goto fail; }
        c = p->data[p->at++];
        if (c != '0') {
            if (c < '1' || c > '9') goto fail;
            while (p->at < p->length && p->data[p->at] >= '0' && p->data[p->at] <= '9') p->at++;
        }
        if (p->at < p->length && p->data[p->at] == '.') {
            p->at++;
            size_t digits = p->at;
            while (p->at < p->length && p->data[p->at] >= '0' && p->data[p->at] <= '9') p->at++;
            if (digits == p->at) goto fail;
        }
        if (p->at < p->length && (p->data[p->at] == 'e' || p->data[p->at] == 'E')) {
            p->at++;
            if (p->at < p->length && (p->data[p->at] == '+' || p->data[p->at] == '-')) p->at++;
            size_t digits = p->at;
            while (p->at < p->length && p->data[p->at] >= '0' && p->data[p->at] <= '9') p->at++;
            if (digits == p->at) goto fail;
        }
        v->text = malloc(p->at - start + 1);
        if (!v->text) goto fail;
        memcpy(v->text, p->data + start, p->at - start);
        v->text[p->at - start] = 0;
        return v;
    }
    const char *literal = c == 't' ? "true" : c == 'f' ? "false" : c == 'n' ? "null" : "";
    size_t n = strlen(literal);
    if (!n || n > p->length - p->at || memcmp(p->data + p->at, literal, n)) goto fail;
    v->kind = c == 'n' ? EPH_JSON_NULL : EPH_JSON_BOOL;
    p->at += n;
    return v;
fail:
    eph_keylime_json_free(v);
    return NULL;
}

eph_json_value_t *eph_keylime_json_parse(const char *data, size_t length) {
    if (!data || !length || length > 65536 || memchr(data, 0, length)) return NULL;
    parser_t p = {.data = (const unsigned char *)data, .length = length};
    eph_json_value_t *root = value(&p, 0);
    whitespace(&p);
    if (p.at != length) { eph_keylime_json_free(root); return NULL; }
    return root;
}

const eph_json_value_t *eph_keylime_json_get(const eph_json_value_t *object, const char *key) {
    if (!object || object->kind != EPH_JSON_OBJECT) return NULL;
    for (size_t i = 0; i < object->count; i++) if (!strcmp(object->keys[i], key)) return object->children[i];
    return NULL;
}

bool eph_keylime_json_uint(const eph_json_value_t *v, uint64_t *number) {
    if (!v || v->kind != EPH_JSON_NUMBER || !v->text || !*v->text) return false;
    uint64_t n = 0;
    for (const char *p = v->text; *p; p++) {
        if (*p < '0' || *p > '9' || n > (UINT64_MAX - (unsigned)(*p - '0')) / 10) return false;
        n = n * 10 + (unsigned)(*p - '0');
    }
    *number = n;
    return true;
}
