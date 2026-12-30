#define _GNU_SOURCE
#include "ephedrine.h"

#include <errno.h>
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Native out-of-band / kernel-memory integrity engine (zero Volatility dependency).
 * Reads either an offline memory dump (--memdump <ELF64|LiME>) or live /proc/kcore.
 */

static int open_memory_source(const eph_ctx_t *ctx,
                              eph_kmem_t *km,
                              eph_detector_result_t *res) {
    if (!ctx->kallsyms.loaded || ctx->kallsyms.addrs_restricted) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "kernel symbol addresses unavailable (kptr_restrict; run as root or pass --kallsyms)");
        return -EACCES;
    }
    if (ctx->kallsyms.stext == 0 || ctx->kallsyms.etext <= ctx->kallsyms.stext) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "could not resolve _stext/_etext bounds from kallsyms");
        return -ENOENT;
    }

    char default_kcore[512];
    const char *path = ctx->memdump_path[0] ? ctx->memdump_path : NULL;
    if (!path) {
        snprintf(default_kcore, sizeof(default_kcore), "%s/kcore", ctx->proc_root);
        path = default_kcore;
    }

    int rc = eph_kmem_open(km, path, &ctx->kallsyms);
    if (rc < 0) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "cannot open kernel memory '%s': %s (needs root or --memdump)",
                path, strerror(-rc));
        return rc;
    }
    eph_kmem_set_page_table_root(km, ctx->page_table_root);
    if (km->machine != EM_X86_64) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note), "unsupported memory architecture (x86-64 required)");
        eph_kmem_close(km);
        return -ENOTSUP;
    }
    return 0;
}

static bool in_core_text(const eph_kallsyms_t *ks, uint64_t addr) {
    return addr >= ks->stext && addr < ks->etext;
}

/*
 * Detector 1: sys_call_table pointer integrity (T2 - Diamorphine, PUMAKIT)
 */
static int run_oob_syscall_table(const eph_ctx_t *ctx,
                                 eph_report_t *report,
                                 eph_detector_result_t *res) {
    eph_kmem_t km;
    if (open_memory_source(ctx, &km, res) < 0) return 0;

    uint64_t sct_addr = 0;
    if (!eph_kallsyms_find(&ctx->kallsyms, "sys_call_table", &sct_addr)) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "sys_call_table not present in kallsyms (normal on dispatcher-only kernels >= 6.9)");
        eph_kmem_close(&km);
        return 0;
    }

    enum { MAX_SYSCALLS = 464 };
    uint64_t entries[MAX_SYSCALLS];
    size_t tbl_bytes = eph_kallsyms_func_size(&ctx->kallsyms, sct_addr, sizeof(entries));
    size_t count = tbl_bytes / sizeof(uint64_t);
    if (count == 0 || count > MAX_SYSCALLS) count = MAX_SYSCALLS;

    int rc = eph_kmem_read_vaddr(&km, sct_addr, entries, count * sizeof(uint64_t));
    if (rc < 0) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "failed to read sys_call_table @ 0x%llx from %s: %s",
                (unsigned long long)sct_addr, km.path, strerror(-rc));
        eph_kmem_close(&km);
        return 0;
    }

    size_t checked = 0;
    size_t hooked = 0;
    for (size_t nr = 0; nr < count; nr++) {
        uint64_t target = entries[nr];
        if (target == 0) continue;
        checked++;
        if (!in_core_text(&ctx->kallsyms, target)) {
            hooked++;
            uint64_t off = 0;
            const eph_ksym_t *sym = eph_kallsyms_resolve(&ctx->kallsyms, target, &off);

            char artifact[512];
            char detail[512];
            eph_fmt(artifact, sizeof(artifact),
                    "syscall[%zu] -> 0x%llx (%s%s%s%s)",
                    nr,
                    (unsigned long long)target,
                    sym ? sym->name : "<unknown/hidden>",
                    (sym && sym->module) ? " [" : "",
                    (sym && sym->module) ? sym->module : "",
                    (sym && sym->module) ? "]" : "");
            eph_fmt(detail, sizeof(detail),
                    "sys_call_table[%zu] points outside core kernel text [0x%llx..0x%llx] "
                    "(read natively from %s). Strong indicator of LKM syscall-table hooking.",
                    nr,
                    (unsigned long long)ctx->kallsyms.stext,
                    (unsigned long long)ctx->kallsyms.etext,
                    km.path);
            eph_report_add_finding(
                report,
                "oob_syscall_table",
                EPH_ENGINE_OUT_OF_BAND,
                "T2",
                EPH_SEV_CRITICAL,
                "Hooked sys_call_table entry pointing outside core kernel text",
                artifact,
                detail);
        }
    }

    if (!checked) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "verified %zu sys_call_table entries from %s (%zu hooked)",
            checked, km.path, hooked);
    eph_kmem_close(&km);
    return 0;
}

/*
 * Detector 2: Function prologues & x64_sys_call dispatcher integrity (T3, T5, T6)
 */
static const char *g_prologue_targets[] = {
    "x64_sys_call",
    "__x64_sys_getdents64",
    "__x64_sys_getdents",
    "__x64_sys_kill",
    "__x64_sys_rmdir",
    "vfs_read",
    "filldir64",
    "filldir",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "ip_rcv",
    "commit_creds",
    NULL
};

static int32_t read_le32s(const uint8_t *p) {
    uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return (int32_t)u;
}

static uint64_t read_le64u(const uint8_t *p) {
    uint64_t u = 0;
    for (int i = 7; i >= 0; i--) {
        u = (u << 8) | p[i];
    }
    return u;
}

static void inspect_x86_prologue(const eph_ctx_t *ctx,
                                 const char *sym_name,
                                 uint64_t addr,
                                 const uint8_t *code,
                                 size_t len,
                                 uint64_t fentry_addr,
                                 const char *mem_src,
                                 eph_report_t *report) {
    if (len < 16) return;

    size_t pos = 0;
    /* Skip optional x86 CET endbr64 (f3 0f 1e fa) */
    if (code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && code[3] == 0xfa) {
        pos = 4;
    }

    /* 1. Classic inline relative JMP (0xE9) or unexpected CALL (0xE8) at entry */
    if (pos + 5 <= len && (code[pos] == 0xe9 || code[pos] == 0xe8)) {
        int32_t rel = read_le32s(code + pos + 1);
        uint64_t target = addr + pos + 5 + (int64_t)rel;

        bool is_fentry = (code[pos] == 0xe8 && fentry_addr != 0 && target == fentry_addr);
        if (!is_fentry && !in_core_text(&ctx->kallsyms, target)) {
            uint64_t off = 0;
            const eph_ksym_t *tsym = eph_kallsyms_resolve(&ctx->kallsyms, target, &off);
            char artifact[512];
            char detail[512];
            eph_fmt(artifact, sizeof(artifact),
                    "%s+0x%zx: %s 0x%llx (%s%s%s%s)",
                    sym_name, pos,
                    code[pos] == 0xe9 ? "JMP" : "CALL",
                    (unsigned long long)target,
                    tsym ? tsym->name : "<trampoline/hidden>",
                    (tsym && tsym->module) ? " [" : "",
                    (tsym && tsym->module) ? tsym->module : "",
                    (tsym && tsym->module) ? "]" : "");
            eph_fmt(detail, sizeof(detail),
                    "Function prologue redirects execution outside core kernel text "
                    "[0x%llx..0x%llx] (read from %s). Indicates inline KHOOK/Reptile patch "
                    "or ftrace/BPF trampoline hook.",
                    (unsigned long long)ctx->kallsyms.stext,
                    (unsigned long long)ctx->kallsyms.etext,
                    mem_src);
            eph_report_add_finding(
                report,
                "oob_dispatcher_prologues",
                EPH_ENGINE_OUT_OF_BAND,
                code[pos] == 0xe9 ? "T5" : "T6",
                EPH_SEV_HIGH,
                "Kernel function prologue redirects outside core kernel text",
                artifact,
                detail);
            return;
        }
    }

    /* 2. Absolute 64-bit inline trampoline: movabs rax, imm64; jmp rax (48 b8 .. ff e0) */
    if (pos + 12 <= len && code[pos] == 0x48 && code[pos + 1] == 0xb8 &&
        code[pos + 10] == 0xff && code[pos + 11] == 0xe0) {
        uint64_t target = read_le64u(code + pos + 2);
        char artifact[512];
        char detail[512];
        eph_fmt(artifact, sizeof(artifact), "%s+0x%zx: movabs rax, 0x%llx; jmp rax",
                sym_name, pos, (unsigned long long)target);
        eph_fmt(detail, sizeof(detail),
                "Absolute 64-bit inline trampoline detected at function prologue in %s "
                "(classic inline kernel hooking).", mem_src);
        eph_report_add_finding(
            report,
            "oob_dispatcher_prologues",
            EPH_ENGINE_OUT_OF_BAND,
            "T5",
            EPH_SEV_CRITICAL,
            "Absolute inline JMP trampoline detected in kernel function prologue",
            artifact,
            detail);
        return;
    }

    /* 3. Indirect RIP-relative jump trampoline: jmp qword ptr [rip + disp32] (ff 25 ..) */
    if (pos + 6 <= len && code[pos] == 0xff && code[pos + 1] == 0x25) {
        char artifact[512];
        eph_fmt(artifact, sizeof(artifact), "%s+0x%zx: ff 25 (indirect RIP jump)", sym_name, pos);
        eph_report_add_finding(
            report,
            "oob_dispatcher_prologues",
            EPH_ENGINE_OUT_OF_BAND,
            "T5",
            EPH_SEV_HIGH,
            "Indirect RIP-relative jump at kernel function prologue",
            artifact,
            "Unexpected indirect jump opcode (ff 25) at kernel function entry.");
        return;
    }

    /* 4. INT3 kprobe breakpoint at entry */
    if (code[pos] == 0xcc) {
        char artifact[512];
        eph_fmt(artifact, sizeof(artifact), "%s+0x%zx: 0xCC (INT3)", sym_name, pos);
        eph_report_add_finding(
            report,
            "oob_dispatcher_prologues",
            EPH_ENGINE_OUT_OF_BAND,
            "T7",
            EPH_SEV_MEDIUM,
            "INT3 breakpoint present at sensitive kernel function entry",
            artifact,
            "Indicates active kprobe or debugger breakpoint on sensitive kernel symbol.");
    }
}

static int run_oob_dispatcher_prologues(const eph_ctx_t *ctx,
                                        eph_report_t *report,
                                        eph_detector_result_t *res) {
    eph_kmem_t km;
    if (open_memory_source(ctx, &km, res) < 0) return 0;

    uint64_t fentry_addr = 0;
    (void)eph_kallsyms_find(&ctx->kallsyms, "__fentry__", &fentry_addr);

    size_t inspected = 0;
    size_t compared = 0, resolved = 0, failed = 0;

    for (size_t i = 0; g_prologue_targets[i] != NULL; i++) {
        const char *sym = g_prologue_targets[i];
        uint64_t addr = 0;
        if (!eph_kallsyms_find(&ctx->kallsyms, sym, &addr)) continue;

        resolved++;
        uint8_t code[32];
        if (eph_kmem_read_vaddr(&km, addr, code, sizeof(code)) < 0) { failed++; continue; }
        inspected++;

        inspect_x86_prologue(ctx, sym, addr, code, sizeof(code), fentry_addr, km.path, report);

        /*
         * If unstripped --vmlinux is provided, compare function body directly.
         * On x86_64, rel32 calls inside core _text are KASLR-invariant, so a
         * modified call site inside x64_sys_call (Diamorphine FlipSwitch T3)
         * or inline patch (T5) shows up immediately as a byte mismatch.
         */
        if (ctx->vmlinux_path[0] != '\0') {
            bool is_dispatcher = (strcmp(sym, "x64_sys_call") == 0);
            size_t cmp_len = is_dispatcher
                             ? eph_kallsyms_func_size(&ctx->kallsyms, addr, 8192)
                             : 32;
            uint8_t *live_buf = malloc(cmp_len);
            uint8_t *disk_buf = malloc(cmp_len);
            size_t disk_len = 0;
            if (live_buf && disk_buf &&
                eph_kmem_read_vaddr(&km, addr, live_buf, cmp_len) == 0 &&
                eph_vmlinux_read_sym(ctx->vmlinux_path, sym, disk_buf, cmp_len, &disk_len) == 0) {
                compared++;
                size_t n = disk_len < cmp_len ? disk_len : cmp_len;
                /* Preserve all differences as review evidence, including legitimate runtime patches. */
                size_t start_off = 0;
                size_t first_diff = n;
                size_t diff_bytes = 0;
                for (size_t k = start_off; k < n; k++) {
                    if (live_buf[k] != disk_buf[k]) {
                        if (first_diff == n) first_diff = k;
                        diff_bytes++;
                    }
                }
                if (diff_bytes > 0) {

                    char artifact[512];
                    char detail[512];
                    eph_fmt(artifact, sizeof(artifact),
                            "%s+0x%zx (%zu/%zu bytes differ vs %s)",
                            sym, first_diff, diff_bytes, n, ctx->vmlinux_path);
                    eph_fmt(detail, sizeof(detail),
                            "Live kernel text in %s diverges from on-disk vmlinux image "
                            "(first byte diff: live=0x%02x vs vmlinux=0x%02x). "
                            "Verify against kernel alternatives/livepatches vs T3/T5 patching.",
                            km.path, live_buf[first_diff], disk_buf[first_diff]);
                    eph_report_add_finding(
                        report,
                        "oob_dispatcher_prologues",
                        EPH_ENGINE_OUT_OF_BAND,
                        is_dispatcher ? "T3" : "T5",
                        EPH_SEV_MEDIUM,
                        is_dispatcher ? "x64_sys_call dispatcher bytes diverge from vmlinux"
                                      : "Kernel function text diverges from vmlinux",
                        artifact,
                        detail);
                }
            } else { failed++; }
            free(live_buf);
            free(disk_buf);
        }
    }

    if (!inspected || failed || (ctx->vmlinux_path[0] && compared != inspected)) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "resolved=%zu inspected=%zu compared=%zu failed=%zu from %s; byte differences require matching build and runtime patch verification",
            resolved, inspected, compared, failed, km.path);
    eph_kmem_close(&km);
    return 0;
}

/*
 * Detector 3: VFS file_operations & /proc/net seq_operations pointer integrity (T4)
 */
static const struct {
    const char *symbol;
    const char *structure; /* declared kernel type, used when BTF omits the variable */
} g_ops_tables[] = {
    { "proc_root_operations", "file_operations" },
    { "proc_root_inode_operations", "inode_operations" },
    { "proc_tgid_base_operations", "file_operations" },
    { "proc_pid_operations", "file_operations" },
    { "tcp4_seq_ops", "seq_operations" },
    { "tcp6_seq_ops", "seq_operations" },
    { "udp_seq_ops", "seq_operations" },
    { "udp6_seq_ops", "seq_operations" },
};

static void ops_coverage_append(eph_detector_result_t *res,
                                const char *symbol, const char *reason) {
    size_t used = strlen(res->coverage);
    if (used < sizeof(res->coverage) - 1) {
        eph_fmt(res->coverage + used, sizeof(res->coverage) - used,
                "%s: %s; ", symbol, reason);
    }
}

static int run_oob_vfs_ops_integrity(const eph_ctx_t *ctx,
                                     eph_report_t *report,
                                     eph_detector_result_t *res) {
    eph_kmem_t km;
    if (open_memory_source(ctx, &km, res) < 0) return 0;
    char default_btf[512];
    eph_fmt(default_btf, sizeof(default_btf), "%s/kernel/btf/vmlinux", ctx->sys_root);
    const char *btf = ctx->btf_path[0] ? ctx->btf_path : default_btf;
    size_t resolved = 0, checked = 0, failed = 0, tables = 0;
    size_t variable_types = 0, fallback_types = 0, module_tables = 0, ambiguous_tables = 0;
    eph_fmt(res->source, sizeof(res->source), "%s", km.path);
    eph_fmt(res->verification, sizeof(res->verification), "symbol-metadata and BTF layout checks");
    eph_fmt(res->coverage, sizeof(res->coverage), "core-owned tables only; BTF must match acquisition; ");
    for (size_t t = 0; t < sizeof(g_ops_tables) / sizeof(g_ops_tables[0]); t++) {
        const char *symbol = g_ops_tables[t].symbol;
        const eph_ksym_t *owner = NULL;
        int lookup = eph_kallsyms_lookup_exact(&ctx->kallsyms, symbol, &owner);
        if (lookup == -ENOENT) {
            ops_coverage_append(res, symbol, "not present");
            continue;
        }
        if (lookup < 0) {
            failed++;
            if (lookup == -EEXIST) {
                ambiguous_tables++;
                ops_coverage_append(res, symbol, "skipped ambiguous symbol address/owner");
            } else {
                ops_coverage_append(res, symbol, "skipped invalid symbol metadata");
            }
            continue;
        }
        uint64_t address = owner->addr;
        resolved++;
        if (!address) {
            failed++;
            ops_coverage_append(res, symbol, "skipped address unavailable");
            continue;
        }
        /* Module-owned tables (e.g. ipv6=m) legitimately point outside core text. */
        if (owner->module) {
            char reason[96];
            eph_fmt(reason, sizeof(reason), "skipped module owner=%.40s", owner->module);
            module_tables++;
            failed++;
            ops_coverage_append(res, symbol, reason);
            continue;
        }
        size_t offsets[128], object_size = 0, count = 0;
        bool used_fallback = false;
        if (ctx->memdump_path[0] && !ctx->btf_path[0]) {
            failed++;
            ops_coverage_append(res, symbol, "skipped offline BTF not supplied");
            continue;
        }
        if (eph_btf_callbacks(btf, symbol, g_ops_tables[t].structure, &object_size,
                              offsets, 128, &count, &used_fallback) < 0) {
            failed++;
            ops_coverage_append(res, symbol, "skipped unusable BTF callback layout");
            continue;
        }
        /* BTF supplies callback offsets. Without a VAR, the symbol-to-structure
         * association comes from g_ops_tables, not from per-variable metadata. */
        size_t available = eph_kallsyms_func_size(&ctx->kallsyms, address, object_size);
        if (available < object_size) {
            failed++;
            ops_coverage_append(res, symbol, "skipped layout exceeds symbol span");
            continue;
        }
        tables++;
        if (used_fallback) fallback_types++;
        else variable_types++;
        size_t table_checked = 0, table_failed = 0;
        for (size_t i = 0; i < count; i++) {
            uint64_t pointer = 0;
            if (address > UINT64_MAX - offsets[i] ||
                eph_kmem_read_vaddr(&km, address + offsets[i], &pointer, sizeof(pointer)) < 0) {
                failed++;
                table_failed++;
                continue;
            }
            checked++;
            table_checked++;
            if (!pointer || in_core_text(&ctx->kallsyms, pointer)) continue;
            char artifact[512];
            eph_fmt(artifact, sizeof(artifact), "%s+0x%zx -> 0x%llx",
                    symbol, offsets[i], (unsigned long long)pointer);
            eph_report_add_finding(report, "oob_vfs_ops_integrity", EPH_ENGINE_OUT_OF_BAND,
                "T4", EPH_SEV_CRITICAL, "Kernel operations callback outside core text", artifact,
                used_fallback
                    ? "Callback read using a declared symbol-to-structure mapping and BTF layout. Verify that mapping, callback ownership, and acquisition provenance."
                    : "Callback read using its BTF variable type. Verify callback ownership and acquisition provenance.");
        }
        char reason[128];
        if (used_fallback) {
            eph_fmt(reason, sizeof(reason), "declared fallback struct=%s callbacks=%zu/%zu read_failures=%zu",
                    g_ops_tables[t].structure, table_checked, count, table_failed);
        } else {
            eph_fmt(reason, sizeof(reason), "BTF variable type callbacks=%zu/%zu read_failures=%zu",
                    table_checked, count, table_failed);
        }
        ops_coverage_append(res, symbol, reason);
    }
    if (!tables || !checked || failed) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "resolved=%zu tables=%zu callbacks=%zu failed=%zu variable_types=%zu fallback_types=%zu module_tables=%zu ambiguous_tables=%zu",
            resolved, tables, checked, failed, variable_types, fallback_types, module_tables, ambiguous_tables);
    eph_kmem_close(&km);
    return 0;
}

static const eph_detector_t g_oob_detectors[] = {
    {
        .id = "oob_syscall_table",
        .name = "Native Syscall Table Integrity",
        .description = "Verifies sys_call_table pointers via /proc/kcore or offline ELF/LiME dump",
        .engine = EPH_ENGINE_OUT_OF_BAND,
        .techniques = "T2",
        .needs_root = true,
        .run = run_oob_syscall_table,
    },
    {
        .id = "oob_dispatcher_prologues",
        .name = "Native Dispatcher & Prologue Integrity",
        .description = "Checks x64_sys_call and sensitive prologues for inline/dispatcher hooks (+ vmlinux diff)",
        .engine = EPH_ENGINE_OUT_OF_BAND,
        .techniques = "T3,T5,T6,T7",
        .needs_root = true,
        .run = run_oob_dispatcher_prologues,
    },
    {
        .id = "oob_vfs_ops_integrity",
        .name = "Native VFS & Net seq_ops Integrity",
        .description = "Verifies procfs/tcp/udp operations pointers point into core kernel text",
        .engine = EPH_ENGINE_OUT_OF_BAND,
        .techniques = "T4",
        .needs_root = true,
        .run = run_oob_vfs_ops_integrity,
    },
};

const eph_detector_t *eph_out_of_band_detectors(size_t *count) {
    if (count) *count = sizeof(g_oob_detectors) / sizeof(g_oob_detectors[0]);
    return g_oob_detectors;
}
