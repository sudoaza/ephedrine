#define _GNU_SOURCE
#include "ephedrine.h"

#include <errno.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Detector 1: Shared kallsyms module ownership & known rootkit symbols (T1, T2)
 * Reuses ctx->kallsyms loaded once in eph_ctx_init().
 */
static const char *g_suspicious_sym_patterns[] = {
    "diamorphine",
    "hacked_getdents",
    "hacked_kill",
    "khook_",
    "reptile_",
    "kovid_",
    "suterusu",
    "adore_",
    "pumakit",
    NULL
};

/*
 * The kernel tags generated code with pseudo-module names that are not real LKMs:
 * JIT-compiled BPF images ("bpf") and ftrace's builtin trampolines
 * ("__builtin__ftrace"). A real LKM could reuse these names, so each exemption
 * requires the expected symbol name AND no /sys/module/<name> entry (a real module
 * always has one, even when it hides itself from /proc/modules).
 */
static bool is_kernel_pseudo_module_sym(const eph_ctx_t *ctx, const eph_ksym_t *s) {
    if (!s->module) return false;

    bool expected;
    if (strcmp(s->module, "bpf") == 0) {
        expected = strncmp(s->name, "bpf_prog_", 9) == 0 ||
                   strncmp(s->name, "bpf_trampoline_", 15) == 0 ||
                   strncmp(s->name, "bpf_dispatcher_", 15) == 0;
    } else if (strcmp(s->module, "__builtin__ftrace") == 0) {
        expected = strcmp(s->name, "ftrace_trampoline") == 0;
    } else {
        return false;
    }
    if (!expected) return false;

    char sysmod[512];
    eph_fmt(sysmod, sizeof(sysmod), "%s/module/%s", ctx->sys_root, s->module);
    return !eph_raw_path_exists(sysmod);
}

static int run_kallsyms_modules(const eph_ctx_t *ctx,
                                eph_report_t *report,
                                eph_detector_result_t *res) {
    if (!ctx->kallsyms.loaded) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "kallsyms unavailable");
        return 0;
    }

    if (!ctx->proc_modules_loaded) res->status = EPH_STATUS_DEGRADED;
    eph_strset_t hidden_mods;
    eph_strset_init(&hidden_mods);
    size_t pattern_hits = 0;

    for (size_t i = 0; i < ctx->kallsyms.count; i++) {
        const eph_ksym_t *s = &ctx->kallsyms.syms[i];

        if (s->module && ctx->proc_modules_loaded &&
            !is_kernel_pseudo_module_sym(ctx, s) &&
            !eph_strset_contains(&ctx->proc_modules, s->module)) {
            eph_strset_add(&hidden_mods, s->module);
        }

        if (pattern_hits < 20) {
            for (size_t k = 0; g_suspicious_sym_patterns[k] != NULL; k++) {
                if (strcasestr(s->name, g_suspicious_sym_patterns[k]) != NULL) {
                    pattern_hits++;
                    char artifact[512];
                    eph_fmt(artifact, sizeof(artifact), "%s%s%s%s",
                            s->name,
                            s->module ? " [" : "",
                            s->module ? s->module : "",
                            s->module ? "]" : "");
                    eph_report_add_finding(
                        report,
                        "ki_kallsyms_modules",
                        EPH_ENGINE_KERNEL_INTEGRITY,
                        "T1",
                        EPH_SEV_CRITICAL,
                        "Known rootkit symbol pattern present in /proc/kallsyms",
                        artifact,
                        "Symbol name matches known LKM rootkit signature in kernel symbol table.");
                    break;
                }
            }
        }
    }

    eph_strset_sort(&hidden_mods);
    for (size_t i = 0; i < hidden_mods.count; i++) {
        char detail[512];
        eph_fmt(detail, sizeof(detail),
                "Kernel symbols tagged [%s] exist in kallsyms, but '%s' is absent "
                "from /proc/modules (strong indicator of hidden LKM).",
                hidden_mods.items[i], hidden_mods.items[i]);
        eph_report_add_finding(
            report,
            "ki_kallsyms_modules",
            EPH_ENGINE_KERNEL_INTEGRITY,
            "T1",
            EPH_SEV_CRITICAL,
            "Hidden module owner detected in /proc/kallsyms",
            hidden_mods.items[i],
            detail);
    }

    if (ctx->kallsyms.addrs_restricted) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "checked %zu symbols (addresses zeroed by kptr_restrict; run as root for full checks)",
                ctx->kallsyms.count);
    } else {
        eph_fmt(res->status_note, sizeof(res->status_note),
                "checked %zu symbols against %zu loaded modules",
                ctx->kallsyms.count, ctx->proc_modules.count);
    }

    eph_strset_free(&hidden_mods);
    return 0;
}

/*
 * Detector 2: Kernel taint, ftrace enabled_functions, and kprobes state (T5, T6, T7)
 */
static const char *g_sensitive_hook_targets[] = {
    "sys_getdents",
    "sys_getdents64",
    "sys_kill",
    "sys_rmdir",
    "filldir",
    "filldir64",
    "vfs_read",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "udp4_seq_show",
    "ip_rcv",
    "iterate_shared",
    "commit_creds",
    "kallsyms_lookup_name",
    NULL
};

static bool matches_sensitive_target(const char *line) {
    for (size_t i = 0; g_sensitive_hook_targets[i] != NULL; i++) {
        if (strstr(line, g_sensitive_hook_targets[i]) != NULL) {
            return true;
        }
    }
    return false;
}

static int run_ftrace_kprobes_taint(const eph_ctx_t *ctx,
                                    eph_report_t *report,
                                    eph_detector_result_t *res) {
    bool degraded = false;
    char note_buf[512] = {0};

    /* 1. Kernel taint mask */
    char taint_path[512];
    snprintf(taint_path, sizeof(taint_path), "%s/sys/kernel/tainted", ctx->proc_root);
    char *tbuf = NULL;
    if (eph_raw_read_file(taint_path, &tbuf, NULL) == 0 && tbuf) {
        unsigned long taint = strtoul(tbuf, NULL, 10);
        bool out_of_tree = (taint & (1UL << 12)) != 0; /* O */
        bool unsigned_mod = (taint & (1UL << 13)) != 0; /* E */
        bool forced_load = (taint & (1UL << 1)) != 0; /* F */

        if (forced_load || (out_of_tree && unsigned_mod)) {
            char detail[512];
            eph_fmt(detail, sizeof(detail),
                    "tainted=%lu (forced_load=%d, out_of_tree=%d, unsigned_module=%d). "
                    "Note: DKMS/NVIDIA/VirtualBox drivers also set O/E bits; verify loaded modules.",
                    taint, forced_load, out_of_tree, unsigned_mod);
            eph_report_add_finding(
                report,
                "ki_ftrace_kprobes_taint",
                EPH_ENGINE_KERNEL_INTEGRITY,
                "T1",
                forced_load ? EPH_SEV_HIGH : EPH_SEV_LOW,
                "Kernel taint flags indicate out-of-tree/unsigned or force-loaded module",
                taint_path,
                detail);
        } else if (ctx->verbose && taint != 0) {
            char detail[256];
            eph_fmt(detail, sizeof(detail), "Kernel taint bitmask is non-zero (%lu).", taint);
            eph_report_add_finding(
                report,
                "ki_ftrace_kprobes_taint",
                EPH_ENGINE_KERNEL_INTEGRITY,
                "T1",
                EPH_SEV_INFO,
                "Kernel taint bitmask is non-zero",
                taint_path,
                detail);
        }
        free(tbuf);
    }

    /* 2. Ftrace enabled_functions */
    char ftrace_paths[2][512];
    snprintf(ftrace_paths[0], sizeof(ftrace_paths[0]), "%s/kernel/tracing/enabled_functions", ctx->sys_root);
    snprintf(ftrace_paths[1], sizeof(ftrace_paths[1]), "%s/kernel/debug/tracing/enabled_functions", ctx->sys_root);

    char *fbuf = NULL;
    const char *used_ftrace = NULL;
    for (int i = 0; i < 2; i++) {
        if (eph_raw_read_file(ftrace_paths[i], &fbuf, NULL) == 0 && fbuf) {
            used_ftrace = ftrace_paths[i];
            break;
        }
    }

    size_t ftrace_hooks = 0;
    if (fbuf) {
        char *saveptr = NULL;
        for (char *line = strtok_r(fbuf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            if (*line == '\0') continue;
            ftrace_hooks++;
            if (matches_sensitive_target(line)) {
                eph_report_add_finding(
                    report,
                    "ki_ftrace_kprobes_taint",
                    EPH_ENGINE_KERNEL_INTEGRITY,
                    "T6",
                    EPH_SEV_HIGH,
                    "Active ftrace callback on rootkit-sensitive kernel function",
                    line,
                    "Ftrace hook attached to a sensitive syscall/VFS/network/credential symbol "
                    "(pattern used by KoviD, PUMAKIT, and ftrace rootkits). Verify callback owner.");
            }
        }
        free(fbuf);
    } else {
        degraded = true;
        eph_fmt(note_buf, sizeof(note_buf), "tracefs enabled_functions unreadable (needs root)");
    }

    /* 3. Active kprobes list */
    char kprobe_path[512];
    snprintf(kprobe_path, sizeof(kprobe_path), "%s/kernel/debug/kprobes/list", ctx->sys_root);
    char *kbuf = NULL;
    size_t kprobe_count = 0;
    if (eph_raw_read_file(kprobe_path, &kbuf, NULL) == 0 && kbuf) {
        char *saveptr = NULL;
        for (char *line = strtok_r(kbuf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            if (*line == '\0') continue;
            kprobe_count++;
            if (matches_sensitive_target(line)) {
                eph_report_add_finding(
                    report,
                    "ki_ftrace_kprobes_taint",
                    EPH_ENGINE_KERNEL_INTEGRITY,
                    "T7",
                    EPH_SEV_HIGH,
                    "Active kprobe on rootkit-sensitive kernel function",
                    line,
                    "Active kprobe registered on a sensitive kernel symbol. Verify owning tool/module.");
            }
        }
        free(kbuf);
    } else {
        degraded = true;
        if (note_buf[0] == '\0') {
            eph_fmt(note_buf, sizeof(note_buf), "debugfs kprobes/list unreadable (needs root)");
        } else {
            strncat(note_buf, "; kprobes/list unreadable",
                    sizeof(note_buf) - strlen(note_buf) - 1);
        }
    }

    if (degraded) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note), "%s", note_buf);
    } else {
        eph_fmt(res->status_note, sizeof(res->status_note),
                "inspected %s (%zu hooks) and kprobes (%zu active)",
                used_ftrace ? used_ftrace : "tracefs", ftrace_hooks, kprobe_count);
    }
    return 0;
}

/*
 * Detector 3: Direct raw-syscall SYS_bpf eBPF program & map inventory (T8)
 * Zero dependency on bpftool or libbpf.
 */
static int raw_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(SYS_bpf, cmd, attr, size);
}

static const char *bpf_prog_type_str(uint32_t t) {
    switch (t) {
    case BPF_PROG_TYPE_KPROBE:         return "kprobe";
    case BPF_PROG_TYPE_TRACEPOINT:     return "tracepoint";
    case BPF_PROG_TYPE_RAW_TRACEPOINT: return "raw_tracepoint";
    case BPF_PROG_TYPE_XDP:            return "xdp";
    case BPF_PROG_TYPE_SCHED_CLS:      return "sched_cls";
    case BPF_PROG_TYPE_SCHED_ACT:      return "sched_act";
    case BPF_PROG_TYPE_TRACING:        return "tracing";
    case BPF_PROG_TYPE_LSM:            return "lsm";
    case BPF_PROG_TYPE_SOCKET_FILTER:  return "socket_filter";
    case BPF_PROG_TYPE_CGROUP_SKB:     return "cgroup_skb";
    case BPF_PROG_TYPE_CGROUP_SOCK:    return "cgroup_sock";
    case BPF_PROG_TYPE_CGROUP_DEVICE:  return "cgroup_device";
    default:                           return "other";
    }
}

static bool is_high_risk_bpf_type(uint32_t t) {
    return t == BPF_PROG_TYPE_KPROBE ||
           t == BPF_PROG_TYPE_TRACEPOINT ||
           t == BPF_PROG_TYPE_RAW_TRACEPOINT ||
           t == BPF_PROG_TYPE_XDP ||
           t == BPF_PROG_TYPE_SCHED_CLS ||
           t == BPF_PROG_TYPE_TRACING ||
           t == BPF_PROG_TYPE_LSM;
}

static int run_ebpf_inventory(const eph_ctx_t *ctx,
                              eph_report_t *report,
                              eph_detector_result_t *res) {
    char ubpf_path[512];
    snprintf(ubpf_path, sizeof(ubpf_path), "%s/sys/kernel/unprivileged_bpf_disabled", ctx->proc_root);
    char *ubuf = NULL;
    if (eph_raw_read_file(ubpf_path, &ubuf, NULL) == 0 && ubuf) {
        if (atoi(ubuf) == 0) {
            eph_report_add_finding(
                report,
                "ki_ebpf_inventory",
                EPH_ENGINE_KERNEL_INTEGRITY,
                "T8",
                EPH_SEV_MEDIUM,
                "Unprivileged eBPF is enabled (unprivileged_bpf_disabled=0)",
                ubpf_path,
                "Non-root processes can load eBPF programs; set kernel.unprivileged_bpf_disabled=1 or 2.");
        }
        free(ubuf);
    }

    uint32_t id = 0;
    size_t prog_count = 0;
    size_t map_count = 0;
    size_t unreadable = 0;

    for (;;) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (raw_bpf(BPF_PROG_GET_NEXT_ID, &attr, sizeof(attr)) < 0) {
            if (errno == ENOENT) break;
            if (errno == EPERM || errno == EACCES) {
                res->status = EPH_STATUS_DEGRADED;
                eph_fmt(res->status_note, sizeof(res->status_note),
                        "SYS_bpf(BPF_PROG_GET_NEXT_ID) denied (%s); requires CAP_BPF or root",
                        strerror(errno));
                return 0;
            }
            res->status = EPH_STATUS_ERROR;
            eph_fmt(res->status_note, sizeof(res->status_note),
                    "SYS_bpf(BPF_PROG_GET_NEXT_ID) failed: %s", strerror(errno));
            return -errno;
        }
        id = attr.next_id;
        prog_count++;

        memset(&attr, 0, sizeof(attr));
        attr.prog_id = id;
        int fd = raw_bpf(BPF_PROG_GET_FD_BY_ID, &attr, sizeof(attr));
        if (fd < 0) { unreadable++; continue; }

        struct bpf_prog_info info;
        memset(&info, 0, sizeof(info));
        memset(&attr, 0, sizeof(attr));
        attr.info.bpf_fd = (uint32_t)fd;
        attr.info.info_len = sizeof(info);
        attr.info.info = (uint64_t)(uintptr_t)&info;

        if (raw_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0) {
            bool unnamed = (info.name[0] == '\0');
            if (is_high_risk_bpf_type(info.type) && (unnamed || ctx->verbose)) {
                char artifact[512];
                char detail[512];
                eph_fmt(artifact, sizeof(artifact), "bpf_prog id=%u type=%s name=%s",
                        info.id,
                        bpf_prog_type_str(info.type),
                        unnamed ? "<unnamed>" : info.name);
                eph_fmt(detail, sizeof(detail),
                        "Loaded eBPF program of hook-capable type '%s' (jited_len=%u, xlated_len=%u, gpl=%u). "
                        "Verify against expected observability/networking stack.",
                        bpf_prog_type_str(info.type),
                        info.jited_prog_len,
                        info.xlated_prog_len,
                        info.gpl_compatible);
                eph_report_add_finding(
                    report,
                    "ki_ebpf_inventory",
                    EPH_ENGINE_KERNEL_INTEGRITY,
                    "T8",
                    unnamed ? EPH_SEV_MEDIUM : EPH_SEV_INFO,
                    unnamed ? "Unnamed hook-capable eBPF program loaded"
                            : "Hook-capable eBPF program loaded",
                    artifact,
                    detail);
            }
        } else { unreadable++; }
        close(fd);
    }

    id = 0;
    for (;;) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (raw_bpf(BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)) < 0) {
            if (errno != ENOENT) unreadable++;
            break;
        }
        id = attr.next_id;
        map_count++;
    }

    if (unreadable) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "enumerated %zu eBPF programs and %zu maps via raw SYS_bpf (%zu reads failed)",
            prog_count, map_count, unreadable);
    return 0;
}

static const eph_detector_t g_kernel_integrity_detectors[] = {
    {
        .id = "ki_kallsyms_modules",
        .name = "Kallsyms Module & Signature Check",
        .description = "Detects hidden module tags and known rootkit symbols in /proc/kallsyms",
        .engine = EPH_ENGINE_KERNEL_INTEGRITY,
        .techniques = "T1,T2",
        .needs_root = true,
        .run = run_kallsyms_modules,
    },
    {
        .id = "ki_ftrace_kprobes_taint",
        .name = "Ftrace, Kprobes & Kernel Taint Check",
        .description = "Inspects kernel taint mask, tracefs enabled_functions, and active kprobes",
        .engine = EPH_ENGINE_KERNEL_INTEGRITY,
        .techniques = "T5,T6,T7",
        .needs_root = true,
        .run = run_ftrace_kprobes_taint,
    },
    {
        .id = "ki_ebpf_inventory",
        .name = "Raw SYS_bpf Program & Map Inventory",
        .description = "Enumerates loaded eBPF programs/maps directly via kernel bpf() syscall",
        .engine = EPH_ENGINE_KERNEL_INTEGRITY,
        .techniques = "T8",
        .needs_root = true,
        .run = run_ebpf_inventory,
    },
};

const eph_detector_t *eph_kernel_integrity_detectors(size_t *count) {
    if (count) *count = sizeof(g_kernel_integrity_detectors) / sizeof(g_kernel_integrity_detectors[0]);
    return g_kernel_integrity_detectors;
}
