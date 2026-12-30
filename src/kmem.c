#define _GNU_SOURCE
#include "ephedrine.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LIME_MAGIC 0x4C694D45u /* "EMiL" little-endian */

struct lime_header {
    uint32_t magic;
    uint32_t version;
    uint64_t s_addr;
    uint64_t e_addr;
    uint8_t  reserved[8];
} __attribute__((packed));

/* --- Shared kallsyms table --- */

static int cmp_ksym_addr(const void *a, const void *b) {
    const eph_ksym_t *sa = (const eph_ksym_t *)a;
    const eph_ksym_t *sb = (const eph_ksym_t *)b;
    if (sa->addr < sb->addr) return -1;
    if (sa->addr > sb->addr) return 1;
    return 0;
}

int eph_kallsyms_load(eph_kallsyms_t *ks, const char *path) {
    memset(ks, 0, sizeof(*ks));
    if (!path) return -EINVAL;

    char *buf = NULL;
    size_t len = 0;
    int rc = eph_raw_read_file(path, &buf, &len);
    if (rc < 0) return rc;

    ks->arena = buf;

    char *p = buf;
    char *end = buf + len;
    while (p < end) {
        char *line = p;
        char *nl = memchr(p, '\n', (size_t)(end - p));
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = end;
        }
        if (*line == '\0') continue;

        char *sp1 = strchr(line, ' ');
        if (!sp1) continue;
        *sp1 = '\0';

        char *type_p = sp1 + 1;
        if (*type_p == '\0') continue;
        char sym_type = *type_p;

        char *sp2 = strchr(type_p, ' ');
        if (!sp2) continue;
        char *sym_name = sp2 + 1;
        if (*sym_name == '\0') continue;

        char *mod_name = NULL;
        char *bracket = strchr(sym_name, '[');
        if (bracket) {
            char *rbr = strchr(bracket + 1, ']');
            if (rbr) {
                *rbr = '\0';
                mod_name = bracket + 1;
            }
            char *trim = bracket;
            while (trim > sym_name && (trim[-1] == ' ' || trim[-1] == '\t')) {
                trim--;
            }
            *trim = '\0';
        }

        uint64_t addr = strtoull(line, NULL, 16);
        if (addr == 0) {
            ks->zero_addrs++;
        }

        if (ks->count == ks->cap) {
            size_t new_cap = ks->cap ? ks->cap * 2 : 16384;
            eph_ksym_t *grown = realloc(ks->syms, new_cap * sizeof(*grown));
            if (!grown) {
                eph_kallsyms_free(ks);
                return -ENOMEM;
            }
            ks->syms = grown;
            ks->cap = new_cap;
        }

        eph_ksym_t *s = &ks->syms[ks->count++];
        s->addr = addr;
        s->type = sym_type;
        s->name = sym_name;
        s->module = mod_name;

        if (!mod_name) {
            if (strcmp(sym_name, "_stext") == 0 ||
                (ks->stext == 0 && strcmp(sym_name, "_text") == 0)) {
                ks->stext = addr;
            } else if (strcmp(sym_name, "_etext") == 0) {
                ks->etext = addr;
            }
        }
    }

    ks->loaded = true;
    ks->addrs_restricted = (ks->count > 0 && ks->zero_addrs == ks->count);
    if (!ks->addrs_restricted && ks->count > 1) {
        qsort(ks->syms, ks->count, sizeof(eph_ksym_t), cmp_ksym_addr);
    }
    return 0;
}

void eph_kallsyms_free(eph_kallsyms_t *ks) {
    if (!ks) return;
    free(ks->syms);
    free(ks->arena);
    memset(ks, 0, sizeof(*ks));
}

bool eph_kallsyms_find(const eph_kallsyms_t *ks, const char *name, uint64_t *out_addr) {
    if (!ks || !ks->loaded || ks->addrs_restricted || !name) return false;
    for (size_t i = 0; i < ks->count; i++) {
        if (strcmp(ks->syms[i].name, name) == 0 && ks->syms[i].addr != 0) {
            if (out_addr) *out_addr = ks->syms[i].addr;
            return true;
        }
    }
    return false;
}

static bool same_ksym_owner(const eph_ksym_t *a, const eph_ksym_t *b) {
    if (!a->module || !b->module) return a->module == b->module;
    return strcmp(a->module, b->module) == 0;
}

int eph_kallsyms_lookup_exact(const eph_kallsyms_t *ks, const char *name,
                              const eph_ksym_t **out_symbol) {
    if (!out_symbol) return -EINVAL;
    *out_symbol = NULL;
    if (!ks || !name || !*name) return -EINVAL;
    if (!ks->loaded || !ks->count) return -ENOENT;
    if (!ks->syms) return -EINVAL;

    const eph_ksym_t *found = NULL;
    for (size_t i = 0; i < ks->count; i++) {
        const eph_ksym_t *symbol = &ks->syms[i];
        if (!symbol->name || strcmp(symbol->name, name)) continue;
        if (found && (symbol->addr != found->addr || !same_ksym_owner(symbol, found))) {
            return -EEXIST;
        }
        found = symbol;
    }
    if (!found) return -ENOENT;

    /* A redacted zero address identifies an unavailable record, not a physical
     * address shared by every other redacted symbol. Named duplicates above
     * must still agree, but unrelated zero-address names are not aliases. */
    if (!found->addr) {
        *out_symbol = found;
        return 0;
    }

    /* A nearest-symbol resolver is unsuitable for ownership decisions: aliases
     * at the exact address must agree with the selected named record. */
    for (size_t i = 0; i < ks->count; i++) {
        const eph_ksym_t *alias = &ks->syms[i];
        if (alias->addr == found->addr && !same_ksym_owner(alias, found)) return -EEXIST;
    }
    *out_symbol = found;
    return 0;
}

const eph_ksym_t *eph_kallsyms_resolve(const eph_kallsyms_t *ks,
                                       uint64_t addr,
                                       uint64_t *out_offset) {
    if (!ks || !ks->loaded || ks->addrs_restricted || ks->count == 0 || addr == 0) {
        return NULL;
    }

    size_t lo = 0, hi = ks->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ks->syms[mid].addr <= addr) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return NULL;
    const eph_ksym_t *best = &ks->syms[lo - 1];
    if (best->addr == 0 || addr - best->addr > 0x100000ULL) {
        return NULL;
    }
    if (out_offset) *out_offset = addr - best->addr;
    return best;
}

size_t eph_kallsyms_func_size(const eph_kallsyms_t *ks, uint64_t addr, size_t max_bytes) {
    if (!ks || !ks->loaded || ks->addrs_restricted || addr == 0) return max_bytes;

    size_t lo = 0, hi = ks->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ks->syms[mid].addr <= addr) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo < ks->count && ks->syms[lo].addr > addr) {
        uint64_t diff = ks->syms[lo].addr - addr;
        return diff < max_bytes ? (size_t)diff : max_bytes;
    }
    return max_bytes;
}

/* --- Native kernel memory reader (ELF64 /proc/kcore & vmcore + LiME) --- */

static int pread_exact(int fd, void *buf, size_t len, uint64_t off) {
    if (off > INT64_MAX || len > (uint64_t)INT64_MAX - off) return -EOVERFLOW;
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        done += (size_t)n;
    }
    return 0;
}

static int parse_elf64_kmem(eph_kmem_t *km) {
    Elf64_Ehdr ehdr;
    int rc = pread_exact(km->fd, &ehdr, sizeof(ehdr), 0);
    if (rc < 0) return rc;

    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB || ehdr.e_ident[EI_VERSION] != EV_CURRENT) {
        return -EINVAL;
    }
    if (ehdr.e_phnum == 0 || ehdr.e_phentsize != sizeof(Elf64_Phdr)) {
        return -EINVAL;
    }

    struct stat st;
    if (fstat(km->fd, &st) < 0) return -errno;
    size_t ph_bytes = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
    if (st.st_size < 0 || ehdr.e_phoff > (uint64_t)st.st_size ||
        ph_bytes > (uint64_t)st.st_size - ehdr.e_phoff) return -EINVAL;
    km->machine = ehdr.e_machine;
    Elf64_Phdr *phdrs = malloc(ph_bytes);
    if (!phdrs) return -ENOMEM;

    rc = pread_exact(km->fd, phdrs, ph_bytes, ehdr.e_phoff);
    if (rc < 0) {
        free(phdrs);
        return rc;
    }

    km->segs = calloc(ehdr.e_phnum, sizeof(*km->segs));
    if (!km->segs) {
        free(phdrs);
        return -ENOMEM;
    }

    for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_filesz == 0) continue;
        if (phdrs[i].p_offset > (uint64_t)st.st_size ||
            phdrs[i].p_filesz > (uint64_t)st.st_size - phdrs[i].p_offset ||
            phdrs[i].p_filesz > UINT64_MAX - phdrs[i].p_vaddr) {
            free(phdrs);
            return -EINVAL;
        }
        eph_kmem_seg_t *seg = &km->segs[km->seg_count++];
        seg->vaddr = phdrs[i].p_vaddr;
        seg->paddr = phdrs[i].p_paddr;
        seg->file_off = phdrs[i].p_offset;
        seg->size = phdrs[i].p_filesz;
    }

    free(phdrs);
    km->kind = EPH_KMEM_ELF64;
    return km->seg_count > 0 ? 0 : -ENOENT;
}

static int parse_lime_kmem(eph_kmem_t *km, const eph_kallsyms_t *ks) {
    struct stat st;
    if (fstat(km->fd, &st) < 0) return -errno;
    uint64_t fsize = (uint64_t)st.st_size;

    uint64_t off = 0;
    size_t cap = 16;
    km->segs = calloc(cap, sizeof(*km->segs));
    if (!km->segs) return -ENOMEM;

    while (off < fsize) {
        if (fsize - off < sizeof(struct lime_header)) return -EINVAL;
        struct lime_header hdr;
        if (pread_exact(km->fd, &hdr, sizeof(hdr), off) < 0) return -EIO;
        if (hdr.magic != LIME_MAGIC || hdr.version != 1 || hdr.e_addr < hdr.s_addr || hdr.e_addr == UINT64_MAX) {
            return -EINVAL;
        }
        uint64_t seg_size = hdr.e_addr - hdr.s_addr + 1;
        uint64_t data_off = off + sizeof(struct lime_header);
        if (seg_size > fsize - data_off) return -EINVAL;

        if (km->seg_count == cap) {
            cap *= 2;
            eph_kmem_seg_t *grown = realloc(km->segs, cap * sizeof(*grown));
            if (!grown) return -ENOMEM;
            km->segs = grown;
        }
        eph_kmem_seg_t *seg = &km->segs[km->seg_count++];
        seg->vaddr = 0;
        seg->paddr = hdr.s_addr;
        seg->file_off = data_off;
        seg->size = seg_size;

        off = data_off + seg_size;
    }

    if (km->seg_count == 0) {
        free(km->segs);
        km->segs = NULL;
        return -ENOENT;
    }

    /*
     * Resolve x86_64 kernel-text virtual->physical delta for LiME dumps by
     * scanning 2 MiB-aligned physical addresses for "Linux version " matching
     * linux_banner when kallsyms is available.
     */
    uint64_t banner_vaddr = 0;
    if (ks && eph_kallsyms_find(ks, "linux_banner", &banner_vaddr)) {
        uint64_t page_off = banner_vaddr & 0x1fffffULL;
        const char needle[] = "Linux version ";
        char probe[sizeof(needle) - 1];

        for (size_t i = 0; i < km->seg_count && !km->has_phys_delta; i++) {
            const eph_kmem_seg_t *s = &km->segs[i];
            uint64_t base = (s->paddr + 0x1fffffULL) & ~0x1fffffULL;
            for (uint64_t pa = base + page_off;
                 pa + sizeof(probe) <= s->paddr + s->size;
                 pa += 0x200000ULL) {
                uint64_t fo = s->file_off + (pa - s->paddr);
                if (pread_exact(km->fd, probe, sizeof(probe), fo) == 0 &&
                    memcmp(probe, needle, sizeof(probe)) == 0) {
                    km->phys_text_delta = banner_vaddr - pa;
                    km->has_phys_delta = true;
                    break;
                }
            }
        }
    }

    km->kind = EPH_KMEM_LIME;
    km->machine = km->has_phys_delta ? EM_X86_64 : EM_NONE;
    return 0;
}

int eph_kmem_open(eph_kmem_t *km, const char *path, const eph_kallsyms_t *ks) {
    memset(km, 0, sizeof(*km));
    km->fd = -1;
    if (!path) return -EINVAL;

    int fd = eph_raw_openat(AT_FDCWD, path, O_RDONLY);
    if (fd < 0) return -errno;
    km->fd = fd;
    eph_fmt(km->path, sizeof(km->path), "%s", path);

    uint8_t magic[4];
    int rc = pread_exact(fd, magic, sizeof(magic), 0);
    if (rc < 0) {
        eph_kmem_close(km);
        return rc;
    }

    if (memcmp(magic, ELFMAG, SELFMAG) == 0) {
        rc = parse_elf64_kmem(km);
    } else {
        uint32_t m32 = 0;
        memcpy(&m32, magic, sizeof(m32));
        if (m32 == LIME_MAGIC) {
            rc = parse_lime_kmem(km, ks);
        } else {
            rc = -EPROTONOSUPPORT;
        }
    }

    if (rc < 0) {
        eph_kmem_close(km);
    }
    return rc;
}

void eph_kmem_close(eph_kmem_t *km) {
    if (!km) return;
    if (km->fd >= 0) close(km->fd);
    free(km->segs);
    memset(km, 0, sizeof(*km));
    km->fd = -1;
}

void eph_kmem_set_page_table_root(eph_kmem_t *km, uint64_t root) {
    if (!km) return;
    km->page_table_root = root && !(root & 0xfff) && root < (1ULL << 52) ? root : 0;
    if (km->kind == EPH_KMEM_LIME && km->page_table_root) km->machine = EM_X86_64;
}

int eph_kmem_read_paddr(const eph_kmem_t *km, uint64_t paddr, void *buf, size_t len) {
    if (!km || km->fd < 0 || !buf || !len || len - 1 > UINT64_MAX - paddr) return -EINVAL;
    unsigned char *out = buf;
    while (len) {
        const eph_kmem_seg_t *segment = NULL;
        for (size_t i = 0; i < km->seg_count; i++) {
            const eph_kmem_seg_t *s = &km->segs[i];
            if (paddr >= s->paddr && paddr - s->paddr < s->size) {
                if (segment) return -EINVAL;
                segment = s;
            }
        }
        if (!segment) return -EFAULT;
        uint64_t offset = paddr - segment->paddr;
        size_t chunk = segment->size - offset < len ? (size_t)(segment->size - offset) : len;
        for (size_t i = 0; i < km->seg_count; i++) {
            const eph_kmem_seg_t *other = &km->segs[i];
            if (other == segment || !other->size) continue;
            bool overlap = other->paddr <= paddr ? paddr - other->paddr < other->size : other->paddr - paddr < chunk;
            if (overlap) return -EINVAL;
        }
        if (segment->file_off > UINT64_MAX - offset) return -EOVERFLOW;
        int rc = pread_exact(km->fd, out, chunk, segment->file_off + offset);
        if (rc < 0) return rc;
        paddr += chunk;
        out += chunk;
        len -= chunk;
    }
    return 0;
}

static int translate_x86_64(const eph_kmem_t *km, uint64_t address, uint64_t *physical, size_t *available) {
    bool upper = (address & (1ULL << 47)) != 0;
    if ((upper && address >> 48 != 0xffff) || (!upper && address >> 48 != 0)) return -EFAULT;
    uint64_t table = km->page_table_root;
    const uint64_t mask = 0x000ffffffffff000ULL;
    for (int shift = 39; shift >= 12; shift -= 9) {
        uint64_t entry = 0;
        int rc = eph_kmem_read_paddr(km, table + ((address >> shift) & 511) * 8, &entry, sizeof(entry));
        if (rc < 0) return rc;
        if (!(entry & 1)) return -EFAULT;
        bool huge = (entry & (1ULL << 7)) && (shift == 30 || shift == 21);
        if (shift == 39 && (entry & (1ULL << 7))) return -EINVAL;
        if (huge || shift == 12) {
            uint64_t offset_mask = (1ULL << shift) - 1;
            if (huge && (entry & mask & offset_mask & ~(1ULL << 12))) return -EINVAL;
            *physical = (entry & mask & ~offset_mask) | (address & offset_mask);
            *available = (size_t)((1ULL << shift) - (address & offset_mask));
            return 0;
        }
        table = entry & mask;
    }
    return -EFAULT;
}

int eph_kmem_read_vaddr(const eph_kmem_t *km, uint64_t vaddr, void *buf, size_t len) {
    if (!km || km->fd < 0 || !buf || !len || len - 1 > UINT64_MAX - vaddr) return -EINVAL;
    unsigned char *out = buf;
    while (len) {
        int rc;
        size_t chunk = len;
        if (km->kind == EPH_KMEM_ELF64) {
            const eph_kmem_seg_t *segment = NULL;
            for (size_t i = 0; i < km->seg_count; i++) {
                const eph_kmem_seg_t *s = &km->segs[i];
                if (s->vaddr && vaddr >= s->vaddr && vaddr - s->vaddr < s->size) { segment = s; break; }
            }
            if (segment) {
                uint64_t offset = vaddr - segment->vaddr;
                chunk = segment->size - offset < len ? (size_t)(segment->size - offset) : len;
                if (segment->file_off > UINT64_MAX - offset) return -EOVERFLOW;
                rc = pread_exact(km->fd, out, chunk, segment->file_off + offset);
            } else if (km->page_table_root && km->machine == EM_X86_64) {
                uint64_t physical;
                rc = translate_x86_64(km, vaddr, &physical, &chunk);
                if (rc < 0) return rc;
                if (chunk > len) chunk = len;
                rc = eph_kmem_read_paddr(km, physical, out, chunk);
            } else return -EFAULT;
        } else if (km->kind == EPH_KMEM_LIME && km->page_table_root) {
            uint64_t physical;
            rc = translate_x86_64(km, vaddr, &physical, &chunk);
            if (rc < 0) return rc;
            if (chunk > len) chunk = len;
            rc = eph_kmem_read_paddr(km, physical, out, chunk);
        } else if (km->kind == EPH_KMEM_LIME && km->has_phys_delta && vaddr >= km->phys_text_delta) {
            rc = eph_kmem_read_paddr(km, vaddr - km->phys_text_delta, out, chunk);
        } else return -EFAULT;
        if (rc < 0) return rc;
        vaddr += chunk;
        out += chunk;
        len -= chunk;
    }
    return 0;
}

/* --- Native unstripped vmlinux ELF64 symbol byte reader --- */

int eph_vmlinux_read_sym(const char *vmlinux_path, const char *sym_name,
                         uint8_t *out_buf, size_t max_len, size_t *out_len) {
    if (!vmlinux_path || !sym_name || !out_buf || !max_len) return -EINVAL;
    if (out_len) *out_len = 0;
    int fd = eph_raw_openat(AT_FDCWD, vmlinux_path, O_RDONLY);
    if (fd < 0) return -errno;
    int rc = -EINVAL;
    Elf64_Shdr *sections = NULL;
    Elf64_Ehdr h;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < 0 || pread_exact(fd, &h, sizeof(h), 0) < 0) goto done;
    uint64_t file_size = (uint64_t)st.st_size;
    if (memcmp(h.e_ident, ELFMAG, SELFMAG) || h.e_ident[EI_CLASS] != ELFCLASS64 ||
        h.e_ident[EI_DATA] != ELFDATA2LSB || h.e_machine != EM_X86_64 ||
        !h.e_shnum || h.e_shentsize != sizeof(Elf64_Shdr) || h.e_shoff > file_size ||
        (size_t)h.e_shnum * sizeof(Elf64_Shdr) > file_size - h.e_shoff) goto done;
    sections = malloc((size_t)h.e_shnum * sizeof(*sections));
    if (!sections) { rc = -ENOMEM; goto done; }
    if (pread_exact(fd, sections, (size_t)h.e_shnum * sizeof(*sections), h.e_shoff) < 0) goto done;
    for (size_t i = 0; i < h.e_shnum; i++) {
        if (sections[i].sh_type != SHT_NOBITS && (sections[i].sh_offset > file_size ||
            sections[i].sh_size > file_size - sections[i].sh_offset)) goto done;
    }
    rc = -ENOENT;
    for (size_t i = 0; i < h.e_shnum; i++) {
        Elf64_Shdr *sh = &sections[i];
        if (sh->sh_type != SHT_SYMTAB) continue;
        if (sh->sh_link >= h.e_shnum || sh->sh_entsize != sizeof(Elf64_Sym) ||
            sh->sh_size % sizeof(Elf64_Sym)) { rc = -EINVAL; goto done; }
        Elf64_Shdr *strings = &sections[sh->sh_link];
        if (strings->sh_type != SHT_STRTAB || !strings->sh_size ||
            strings->sh_size > 64u * 1024u * 1024u) { rc = -EINVAL; goto done; }
        char *names = malloc(strings->sh_size);
        if (!names) { rc = -ENOMEM; goto done; }
        if (pread_exact(fd, names, strings->sh_size, strings->sh_offset) < 0) { free(names); rc = -EIO; goto done; }
        for (size_t j = 0; j < sh->sh_size / sizeof(Elf64_Sym); j++) {
            Elf64_Sym sym;
            if (pread_exact(fd, &sym, sizeof(sym), sh->sh_offset + j * sizeof(sym)) < 0) { rc = -EIO; break; }
            if (sym.st_name >= strings->sh_size ||
                !memchr(names + sym.st_name, 0, strings->sh_size - sym.st_name)) { rc = -EINVAL; break; }
            if (strcmp(names + sym.st_name, sym_name)) continue;
            if (!sym.st_shndx || sym.st_shndx >= h.e_shnum) { rc = -EINVAL; break; }
            Elf64_Shdr *target = &sections[sym.st_shndx];
            if (target->sh_type == SHT_NOBITS || sym.st_value < target->sh_addr) { rc = -EINVAL; break; }
            uint64_t offset = sym.st_value - target->sh_addr;
            if (offset >= target->sh_size || !sym.st_size || sym.st_size > target->sh_size - offset) { rc = -EINVAL; break; }
            size_t want = sym.st_size < max_len ? (size_t)sym.st_size : max_len;
            rc = pread_exact(fd, out_buf, want, target->sh_offset + offset);
            if (!rc && out_len) *out_len = want;
            break;
        }
        free(names);
        if (rc != -ENOENT) break;
    }
done:
    free(sections);
    close(fd);
    return rc;
}
