#define _GNU_SOURCE
#include "ephedrine.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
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
        ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return -EINVAL;
    }
    if (ehdr.e_phnum == 0 || ehdr.e_phentsize != sizeof(Elf64_Phdr)) {
        return -EINVAL;
    }

    size_t ph_bytes = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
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

    while (off + sizeof(struct lime_header) <= fsize) {
        struct lime_header hdr;
        if (pread_exact(km->fd, &hdr, sizeof(hdr), off) < 0) break;
        if (hdr.magic != LIME_MAGIC || hdr.e_addr < hdr.s_addr) {
            if (km->seg_count == 0) {
                free(km->segs);
                km->segs = NULL;
                return -EINVAL;
            }
            break;
        }
        uint64_t seg_size = hdr.e_addr - hdr.s_addr + 1;
        uint64_t data_off = off + sizeof(struct lime_header);
        if (data_off + seg_size > fsize) break;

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

int eph_kmem_read_vaddr(const eph_kmem_t *km, uint64_t vaddr, void *buf, size_t len) {
    if (!km || km->fd < 0 || !buf || len == 0) return -EINVAL;

    if (km->kind == EPH_KMEM_ELF64) {
        for (size_t i = 0; i < km->seg_count; i++) {
            const eph_kmem_seg_t *s = &km->segs[i];
            if (s->vaddr != 0 && vaddr >= s->vaddr &&
                (vaddr - s->vaddr) + len <= s->size) {
                return pread_exact(km->fd, buf, len, s->file_off + (vaddr - s->vaddr));
            }
        }
        return -EFAULT;
    }

    if (km->kind == EPH_KMEM_LIME && km->has_phys_delta && vaddr >= km->phys_text_delta) {
        uint64_t paddr = vaddr - km->phys_text_delta;
        for (size_t i = 0; i < km->seg_count; i++) {
            const eph_kmem_seg_t *s = &km->segs[i];
            if (paddr >= s->paddr && (paddr - s->paddr) + len <= s->size) {
                return pread_exact(km->fd, buf, len, s->file_off + (paddr - s->paddr));
            }
        }
    }

    return -EFAULT;
}

/* --- Native unstripped vmlinux ELF64 symbol byte reader --- */

int eph_vmlinux_read_sym(const char *vmlinux_path,
                         const char *sym_name,
                         uint8_t *out_buf,
                         size_t max_len,
                         size_t *out_len) {
    if (!vmlinux_path || !sym_name || !out_buf || max_len == 0) return -EINVAL;
    if (out_len) *out_len = 0;

    int fd = eph_raw_openat(AT_FDCWD, vmlinux_path, O_RDONLY);
    if (fd < 0) return -errno;

    Elf64_Ehdr ehdr;
    int rc = pread_exact(fd, &ehdr, sizeof(ehdr), 0);
    if (rc < 0 || memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_shnum == 0 || ehdr.e_shentsize != sizeof(Elf64_Shdr)) {
        close(fd);
        return -EINVAL;
    }

    size_t sh_bytes = (size_t)ehdr.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr *shdrs = malloc(sh_bytes);
    if (!shdrs) {
        close(fd);
        return -ENOMEM;
    }
    rc = pread_exact(fd, shdrs, sh_bytes, ehdr.e_shoff);
    if (rc < 0) {
        free(shdrs);
        close(fd);
        return rc;
    }

    rc = -ENOENT;
    for (uint16_t i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type != SHT_SYMTAB) continue;
        if (shdrs[i].sh_link >= ehdr.e_shnum) continue;

        const Elf64_Shdr *str_sh = &shdrs[shdrs[i].sh_link];
        char *strtab = malloc(str_sh->sh_size);
        Elf64_Sym *syms = malloc(shdrs[i].sh_size);
        if (!strtab || !syms) {
            free(strtab);
            free(syms);
            rc = -ENOMEM;
            break;
        }

        if (pread_exact(fd, strtab, str_sh->sh_size, str_sh->sh_offset) == 0 &&
            pread_exact(fd, syms, shdrs[i].sh_size, shdrs[i].sh_offset) == 0) {
            size_t nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
            for (size_t s = 0; s < nsyms; s++) {
                if (syms[s].st_name >= str_sh->sh_size) continue;
                if (strcmp(strtab + syms[s].st_name, sym_name) != 0) continue;
                if (syms[s].st_shndx == SHN_UNDEF || syms[s].st_shndx >= ehdr.e_shnum) continue;

                const Elf64_Shdr *target_sh = &shdrs[syms[s].st_shndx];
                if (syms[s].st_value < target_sh->sh_addr) continue;
                uint64_t sec_off = syms[s].st_value - target_sh->sh_addr;
                size_t want = syms[s].st_size ? (size_t)syms[s].st_size : max_len;
                if (want > max_len) want = max_len;
                if (sec_off + want > target_sh->sh_size) {
                    want = (size_t)(target_sh->sh_size - sec_off);
                }

                if (pread_exact(fd, out_buf, want, target_sh->sh_offset + sec_off) == 0) {
                    if (out_len) *out_len = want;
                    rc = 0;
                }
                break;
            }
        }

        free(strtab);
        free(syms);
        if (rc == 0) break;
    }

    free(shdrs);
    close(fd);
    return rc;
}
