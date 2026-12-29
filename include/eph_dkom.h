#ifndef EPH_DKOM_H
#define EPH_DKOM_H

#include "ephedrine.h"

typedef struct eph_btf eph_btf_t;
typedef struct {
    size_t offset;
    size_t size;
    uint32_t kind;
    size_t element_size;
    size_t element_count;
} eph_btf_field_t;

int eph_btf_open(eph_btf_t **out, const char *path);
void eph_btf_close(eph_btf_t *btf);
int eph_btf_structure_size(const eph_btf_t *btf, const char *name, size_t *size);
int eph_btf_member(const eph_btf_t *btf, const char *structure,
                   const char *member_path, eph_btf_field_t *field);

const eph_detector_t *eph_dkom_detectors(size_t *count);

#endif
