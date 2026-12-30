#include "eph_dkom.h"

#include <errno.h>
#include <linux/btf.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const unsigned char *types;
    const char *strings;
    size_t string_size;
    const struct btf_type **ids;
    size_t count;
} btf_view_t;

static const char *btf_string(const btf_view_t *view, uint32_t offset) {
    if (offset >= view->string_size) return NULL;
    const char *s = view->strings + offset;
    return memchr(s, 0, view->string_size - offset) ? s : NULL;
}

static const struct btf_type *btf_resolve(const btf_view_t *view, uint32_t id) {
    for (unsigned int depth = 0; depth < 32 && id && id <= view->count; depth++) {
        const struct btf_type *t = view->ids[id];
        switch (BTF_INFO_KIND(t->info)) {
        case BTF_KIND_TYPEDEF:
        case BTF_KIND_VOLATILE:
        case BTF_KIND_CONST:
        case BTF_KIND_RESTRICT:
        case BTF_KIND_TYPE_TAG:
            id = t->type;
            break;
        default:
            return t;
        }
    }
    return NULL;
}

/* Pointers may legally reach void through qualifiers and typedefs. Keep that
 * terminal distinct from an invalid ID, modifier cycle, or exhausted bound. */
static int btf_pointer_target(const btf_view_t *view, uint32_t id,
                              const struct btf_type **target) {
    *target = NULL;
    for (unsigned int depth = 0; depth < 32; depth++) {
        if (!id) return 0;
        if (id > view->count) return -EINVAL;
        const struct btf_type *t = view->ids[id];
        switch (BTF_INFO_KIND(t->info)) {
        case BTF_KIND_TYPEDEF:
        case BTF_KIND_VOLATILE:
        case BTF_KIND_CONST:
        case BTF_KIND_RESTRICT:
        case BTF_KIND_TYPE_TAG:
            id = t->type;
            break;
        default:
            *target = t;
            return 0;
        }
    }
    return id ? -EINVAL : 0;
}

/* BTF records are validated before any ID or member is dereferenced. */
static int btf_index(btf_view_t *view, size_t type_size) {
    size_t offset = 0;
    while (offset < type_size) {
        if (type_size - offset < sizeof(struct btf_type)) return -EINVAL;
        const struct btf_type *t = (const struct btf_type *)(view->types + offset);
        size_t n = BTF_INFO_VLEN(t->info), extra;
        switch (BTF_INFO_KIND(t->info)) {
        case BTF_KIND_INT: extra = 4; break;
        case BTF_KIND_ARRAY: extra = 12; break;
        case BTF_KIND_STRUCT:
        case BTF_KIND_UNION: extra = n * 12; break;
        case BTF_KIND_ENUM: extra = n * 8; break;
        case BTF_KIND_FUNC_PROTO: extra = n * 8; break;
        case BTF_KIND_VAR: extra = 4; break;
        case BTF_KIND_DATASEC: extra = n * 12; break;
        case BTF_KIND_DECL_TAG: extra = 4; break;
        case BTF_KIND_ENUM64: extra = n * 12; break;
        case BTF_KIND_PTR:
        case BTF_KIND_FWD:
        case BTF_KIND_TYPEDEF:
        case BTF_KIND_VOLATILE:
        case BTF_KIND_CONST:
        case BTF_KIND_RESTRICT:
        case BTF_KIND_FUNC:
        case BTF_KIND_FLOAT:
        case BTF_KIND_TYPE_TAG: extra = 0; break;
        default: return -ENOTSUP;
        }
        if (extra > type_size - offset - sizeof(*t) || !btf_string(view, t->name_off)) return -EINVAL;
        view->ids[++view->count] = t;
        offset += sizeof(*t) + extra;
    }
    return 0;
}

struct eph_btf {
    char *raw;
    btf_view_t view;
};

int eph_btf_open(eph_btf_t **out, const char *path) {
    if (!out || !path) return -EINVAL;
    *out = NULL;
    char *raw = NULL;
    size_t size = 0;
    int rc = eph_raw_read_file(path, &raw, &size);
    if (rc < 0) return rc;
    /* Newer UAPI headers append layout fields to struct btf_header. Only the original
     * fields are required, so acceptance must not depend on the build host's headers. */
    enum { BTF_BASE_HEADER = offsetof(struct btf_header, str_len) + sizeof(uint32_t) };
    struct btf_header h = {0};
    if (size < BTF_BASE_HEADER) { free(raw); return -EINVAL; }
    memcpy(&h, raw, BTF_BASE_HEADER);
    if (h.magic != BTF_MAGIC || h.version != BTF_VERSION || h.flags ||
        h.hdr_len < BTF_BASE_HEADER || h.hdr_len > size || (h.hdr_len & 3) || (h.type_off & 3) ||
        h.type_off > size - h.hdr_len || h.type_len > size - h.hdr_len - h.type_off ||
        h.str_off > size - h.hdr_len || h.str_len > size - h.hdr_len - h.str_off) {
        free(raw);
        return -EINVAL;
    }
    btf_view_t view = {
        .types = (const unsigned char *)raw + h.hdr_len + h.type_off,
        .strings = raw + h.hdr_len + h.str_off,
        .string_size = h.str_len,
    };
    if (!view.string_size || view.strings[0] ||
        (h.type_off < h.str_off + (uint64_t)h.str_len && h.str_off < h.type_off + (uint64_t)h.type_len)) {
        free(raw);
        return -EINVAL;
    }
    view.ids = calloc(h.type_len / sizeof(struct btf_type) + 1, sizeof(*view.ids));
    if (!view.ids) { free(raw); return -ENOMEM; }
    rc = btf_index(&view, h.type_len);
    if (rc < 0) { free(view.ids); free(raw); return rc; }
    eph_btf_t *btf = calloc(1, sizeof(*btf));
    if (!btf) { free(view.ids); free(raw); return -ENOMEM; }
    btf->raw = raw;
    btf->view = view;
    *out = btf;
    return 0;
}


void eph_btf_close(eph_btf_t *btf) {
    if (!btf) return;
    free(btf->view.ids);
    free(btf->raw);
    free(btf);
}

static const struct btf_type *named_structure(const eph_btf_t *btf, const char *name) {
    const struct btf_type *found = NULL;
    for (size_t id = 1; id <= btf->view.count; id++) {
        const struct btf_type *t = btf->view.ids[id];
        if (BTF_INFO_KIND(t->info) != BTF_KIND_STRUCT || strcmp(btf_string(&btf->view, t->name_off), name)) continue;
        if (found) return NULL;
        found = t;
    }
    return found;
}

int eph_btf_structure_size(const eph_btf_t *btf, const char *name, size_t *size) {
    if (!btf || !name || !size) return -EINVAL;
    const struct btf_type *t = named_structure(btf, name);
    if (!t) return -ENOENT;
    *size = t->size;
    return 0;
}

static size_t type_size(const btf_view_t *view, const struct btf_type *type, unsigned depth) {
    if (!type || depth > 16) return 0;
    switch (BTF_INFO_KIND(type->info)) {
    case BTF_KIND_PTR: return sizeof(uint64_t);
    case BTF_KIND_INT:
    case BTF_KIND_ENUM:
    case BTF_KIND_ENUM64:
    case BTF_KIND_FLOAT:
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION: return type->size;
    case BTF_KIND_ARRAY: {
        const struct btf_array *array = (const struct btf_array *)(type + 1);
        size_t element = type_size(view, btf_resolve(view, array->type), depth + 1);
        return element && array->nelems <= SIZE_MAX / element ? element * array->nelems : 0;
    }
    default: return 0;
    }
}

int eph_btf_member(const eph_btf_t *btf, const char *structure,
                   const char *member_path, eph_btf_field_t *field) {
    if (!btf || !structure || !member_path || !field || !*member_path || strlen(member_path) > 255) return -EINVAL;
    if (*member_path == '.' || member_path[strlen(member_path) - 1] == '.' || strstr(member_path, "..")) return -EINVAL;
    memset(field, 0, sizeof(*field));
    const struct btf_type *object = named_structure(btf, structure);
    if (!object) return -ENOENT;
    char path[256];
    memcpy(path, member_path, strlen(member_path) + 1);
    char *save = NULL;
    char *part = strtok_r(path, ".", &save);
    size_t total = 0;
    for (unsigned depth = 0; part && depth < 32; depth++) {
        uint32_t kind = BTF_INFO_KIND(object->info);
        if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) return -EINVAL;
        const struct btf_member *members = (const struct btf_member *)(object + 1);
        const struct btf_member *member = NULL;
        for (size_t i = 0; i < BTF_INFO_VLEN(object->info); i++) {
            const char *name = btf_string(&btf->view, members[i].name_off);
            if (!name) return -EINVAL;
            if (!strcmp(name, part)) { if (member) return -EINVAL; member = &members[i]; }
        }
        if (!member) return -ENOENT;
        uint32_t bits = member->offset;
        if (BTF_INFO_KFLAG(object->info)) {
            if (BTF_MEMBER_BITFIELD_SIZE(bits)) return -ENOTSUP;
            bits = BTF_MEMBER_BIT_OFFSET(bits);
        }
        if (bits & 7) return -ENOTSUP;
        size_t offset = bits / 8;
        const struct btf_type *type = btf_resolve(&btf->view, member->type);
        if (!type) return -EINVAL;
        size_t size = type_size(&btf->view, type, 0);
        if (offset > object->size || size > object->size - offset || total > SIZE_MAX - offset) return -EINVAL;
        total += offset;
        part = strtok_r(NULL, ".", &save);
        if (part) { object = type; continue; }
        field->offset = total;
        field->size = size;
        field->kind = BTF_INFO_KIND(type->info);
        if (field->kind == BTF_KIND_ARRAY) {
            const struct btf_array *array = (const struct btf_array *)(type + 1);
            field->element_size = type_size(&btf->view, btf_resolve(&btf->view, array->type), 0);
            field->element_count = array->nelems;
            if (!field->element_size) return -EINVAL;
        }
        return 0;
    }
    return -EINVAL;
}

int eph_btf_callbacks(const char *path, const char *variable, const char *structure,
                      size_t *object_size, size_t *offsets, size_t capacity,
                      size_t *count, bool *used_fallback) {
    if (used_fallback) *used_fallback = false;
    if (object_size) *object_size = 0;
    if (count) *count = 0;
    if (!object_size || !count || !path || !*path || !variable || !*variable || (!offsets && capacity)) return -EINVAL;
    bool fallback = false;
    eph_btf_t *btf = NULL;
    int rc = eph_btf_open(&btf, path);
    if (rc < 0) return rc;
    btf_view_t view = btf->view;
    const struct btf_type *object = NULL;
    if (rc < 0) goto done;
    for (size_t id = 1; id <= view.count; id++) {
        const struct btf_type *t = view.ids[id];
        if (BTF_INFO_KIND(t->info) != BTF_KIND_VAR || strcmp(btf_string(&view, t->name_off), variable)) continue;
        if (object) { rc = -EINVAL; goto done; }
        object = btf_resolve(&view, t->type);
        if (!object) { rc = -EINVAL; goto done; }
    }
    /* A named structure is only a fallback when no matching variable exists.
     * Malformed matching variables have already failed above. */
    if (!object && structure && *structure) {
        object = named_structure(btf, structure);
        fallback = object != NULL;
    }
    if (!object || BTF_INFO_KIND(object->info) != BTF_KIND_STRUCT) { rc = -ENOENT; goto done; }
    *object_size = object->size;
    const struct btf_member *members = (const struct btf_member *)(object + 1);
    for (size_t i = 0; i < BTF_INFO_VLEN(object->info); i++) {
        const struct btf_type *ptr = btf_resolve(&view, members[i].type);
        if (!ptr) { rc = -EINVAL; goto done; }
        if (BTF_INFO_KIND(ptr->info) != BTF_KIND_PTR) continue;
        /* Type zero is a valid void pointee. A nonzero unresolvable target is
         * malformed metadata, not evidence that the member is a data pointer. */
        const struct btf_type *target = NULL;
        if (btf_pointer_target(&view, ptr->type, &target) < 0) { rc = -EINVAL; goto done; }
        if (!target || BTF_INFO_KIND(target->info) != BTF_KIND_FUNC_PROTO) continue;
        uint32_t bits = members[i].offset;
        if (BTF_INFO_KFLAG(object->info)) {
            if (BTF_MEMBER_BITFIELD_SIZE(bits)) { rc = -EINVAL; goto done; }
            bits = BTF_MEMBER_BIT_OFFSET(bits);
        }
        size_t offset = bits / 8;
        if ((bits & 7) || offset > object->size || object->size - offset < sizeof(uint64_t)) { rc = -EINVAL; goto done; }
        if (*count == capacity) { rc = -E2BIG; goto done; }
        offsets[(*count)++] = offset;
    }
    rc = *count ? 0 : -ENOENT;
done:
    if (rc < 0) { *count = 0; *object_size = 0; }
    else if (used_fallback) *used_fallback = fallback;
    eph_btf_close(btf);
    return rc;
}
