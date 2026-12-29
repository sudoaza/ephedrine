#include "ephedrine.h"

#include <errno.h>
#include <linux/btf.h>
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

int eph_btf_callbacks(const char *path, const char *variable,
                      size_t *object_size, size_t *offsets, size_t capacity,
                      size_t *count) {
    *object_size = 0;
    *count = 0;
    char *raw = NULL;
    size_t size = 0;
    int rc = eph_raw_read_file(path, &raw, &size);
    if (rc < 0) return rc;
    struct btf_header h;
    if (size < sizeof(h)) { free(raw); return -EINVAL; }
    memcpy(&h, raw, sizeof(h));
    if (h.magic != BTF_MAGIC || h.version != BTF_VERSION || h.flags ||
        h.hdr_len < sizeof(h) || h.hdr_len > size || (h.hdr_len & 3) || (h.type_off & 3) ||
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
    const struct btf_type *object = NULL;
    if (rc < 0) goto done;
    for (size_t id = 1; id <= view.count; id++) {
        const struct btf_type *t = view.ids[id];
        if (BTF_INFO_KIND(t->info) != BTF_KIND_VAR || strcmp(btf_string(&view, t->name_off), variable)) continue;
        if (object) { rc = -EINVAL; goto done; }
        object = btf_resolve(&view, t->type);
        if (!object) { rc = -EINVAL; goto done; }
    }
    if (!object || BTF_INFO_KIND(object->info) != BTF_KIND_STRUCT) { rc = -ENOENT; goto done; }
    *object_size = object->size;
    const struct btf_member *members = (const struct btf_member *)(object + 1);
    for (size_t i = 0; i < BTF_INFO_VLEN(object->info); i++) {
        const struct btf_type *ptr = btf_resolve(&view, members[i].type);
        if (!ptr) { rc = -EINVAL; goto done; }
        if (BTF_INFO_KIND(ptr->info) != BTF_KIND_PTR) continue;
        const struct btf_type *target = btf_resolve(&view, ptr->type);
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
    free(view.ids);
    free(raw);
    return rc;
}
