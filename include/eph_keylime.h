#ifndef EPH_KEYLIME_H
#define EPH_KEYLIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { EPH_JSON_NULL, EPH_JSON_BOOL, EPH_JSON_NUMBER,
               EPH_JSON_STRING, EPH_JSON_OBJECT, EPH_JSON_ARRAY } eph_json_kind_t;
typedef struct eph_json_value eph_json_value_t;
struct eph_json_value {
    eph_json_kind_t kind;
    char *text;
    char **keys;
    eph_json_value_t **children;
    size_t count;
};

eph_json_value_t *eph_keylime_json_parse(const char *data, size_t length);
void eph_keylime_json_free(eph_json_value_t *value);
const eph_json_value_t *eph_keylime_json_get(const eph_json_value_t *object, const char *key);
bool eph_keylime_json_uint(const eph_json_value_t *value, uint64_t *number);

#endif
