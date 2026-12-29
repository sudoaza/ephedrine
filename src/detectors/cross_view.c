#define _GNU_SOURCE
#include "ephedrine.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Detector 1: /proc/modules vs /sys/module cross-view (T1 - Diamorphine)
 *
 * Loadable kernel modules expose /sys/module/<name>/initstate (or coresize/refcnt),
 * whereas built-in kernel subsystems under /sys/module/ do not. Filtering to entries
 * with loadable-module sysfs attributes eliminates built-in false positives while
 * still catching Diamorphine-style list_del(&THIS_MODULE->list) self-hiding.
 */
static int run_proc_sysfs_modules(const eph_ctx_t *ctx,
                                  eph_report_t *report,
                                  eph_detector_result_t *res) {
    if (!ctx->proc_modules_loaded) {
        res->status = EPH_STATUS_ERROR;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "could not read %s/modules", ctx->proc_root);
        return -EIO;
    }

    char sys_mod_dir[512];
    snprintf(sys_mod_dir, sizeof(sys_mod_dir), "%s/module", ctx->sys_root);

    eph_strset_t sys_mods;
    eph_strset_init(&sys_mods);
    int rc = eph_raw_list_dir(sys_mod_dir, &sys_mods);
    if (rc < 0) {
        eph_strset_free(&sys_mods);
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "cannot list %s: %s", sys_mod_dir, strerror(-rc));
        return 0;
    }

    size_t lkm_count = 0;
    for (size_t i = 0; i < sys_mods.count; i++) {
        const char *name = sys_mods.items[i];
        char p_init[640], p_core[640], p_ref[640];
        snprintf(p_init, sizeof(p_init), "%s/%s/initstate", sys_mod_dir, name);
        snprintf(p_core, sizeof(p_core), "%s/%s/coresize", sys_mod_dir, name);
        snprintf(p_ref,  sizeof(p_ref),  "%s/%s/refcnt",   sys_mod_dir, name);

        bool is_lkm = eph_raw_path_exists(p_init) ||
                      eph_raw_path_exists(p_core) ||
                      eph_raw_path_exists(p_ref);
        if (!is_lkm) {
            continue;
        }
        lkm_count++;

        if (!eph_strset_contains(&ctx->proc_modules, name)) {
            char artifact[512];
            eph_fmt(artifact, sizeof(artifact), "%s/%s", sys_mod_dir, name);
            eph_report_add_finding(
                report,
                "cv_proc_sysfs_modules",
                EPH_ENGINE_CROSS_VIEW,
                "T1",
                EPH_SEV_CRITICAL,
                "Loadable kernel module present in sysfs but hidden from /proc/modules",
                artifact,
                "Module exposes loadable-module sysfs attributes (initstate/coresize/refcnt) "
                "but is absent from /proc/modules (classic list_del self-hiding, e.g. Diamorphine).");
        }
    }

    snprintf(res->status_note, sizeof(res->status_note),
             "compared %zu /proc/modules entries against %zu loadable /sys/module entries",
             ctx->proc_modules.count, lkm_count);
    eph_strset_free(&sys_mods);
    return 0;
}

/*
 * Detector 2: /proc numeric PIDs vs cgroup.procs cross-view (T1, T2, T4)
 */
static bool collect_cgroup_pids(const char *dir, int depth, eph_strset_t *out_pids) {
    if (depth > 16) return false;
    bool complete = true;

    char procs_path[640];
    snprintf(procs_path, sizeof(procs_path), "%s/cgroup.procs", dir);
    char *buf = NULL;
    int read_rc = eph_raw_read_file(procs_path, &buf, NULL);
    if (read_rc == 0 && buf) {
        char *saveptr = NULL;
        for (char *line = strtok_r(buf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            if (eph_is_numeric(line) && strtol(line, NULL, 10) > 0) {
                if (eph_strset_add(out_pids, line) < 0) complete = false;
            }
        }
        free(buf);
    } else if (read_rc != -ENOENT) { complete = false; }

    eph_strset_t entries;
    eph_strset_init(&entries);
    if (eph_raw_list_dir(dir, &entries) < 0) {
        eph_strset_free(&entries);
        return false;
    }

    for (size_t i = 0; i < entries.count; i++) {
        char child[640];
        int n = snprintf(child, sizeof(child), "%s/%s", dir, entries.items[i]);
        if (n < 0 || (size_t)n >= sizeof(child)) continue;

        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (!collect_cgroup_pids(child, depth + 1, out_pids)) complete = false;
        }
    }
    eph_strset_free(&entries);
    return complete;
}

static int run_proc_cgroup_procs(const eph_ctx_t *ctx,
                                 eph_report_t *report,
                                 eph_detector_result_t *res) {
    char cg_root[512];
    snprintf(cg_root, sizeof(cg_root), "%s/fs/cgroup", ctx->sys_root);
    if (!eph_raw_path_exists(cg_root)) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "%s not mounted", cg_root);
        return 0;
    }

    eph_strset_t proc_entries, cg_pids, candidates;
    eph_strset_init(&proc_entries);
    eph_strset_init(&cg_pids);
    eph_strset_init(&candidates);

    int rc = eph_raw_list_dir(ctx->proc_root, &proc_entries);
    if (rc < 0) {
        eph_strset_free(&proc_entries);
        res->status = EPH_STATUS_ERROR;
        return rc;
    }

    bool complete = collect_cgroup_pids(cg_root, 0, &cg_pids);
    if (!complete || !cg_pids.count) res->status = EPH_STATUS_DEGRADED;
    eph_strset_sort(&cg_pids);

    for (size_t i = 0; i < cg_pids.count; i++) {
        if (!eph_strset_contains(&proc_entries, cg_pids.items[i])) {
            eph_strset_add(&candidates, cg_pids.items[i]);
        }
    }

    /*
     * Re-verify candidates against a fresh /proc listing + kill(pid, 0) to
     * eliminate short-lived process spawn/exit races.
     */
    if (candidates.count > 0) {
        eph_strset_t proc_recheck;
        eph_strset_init(&proc_recheck);
        if (eph_raw_list_dir(ctx->proc_root, &proc_recheck) == 0) {
            for (size_t i = 0; i < candidates.count; i++) {
                const char *pid_str = candidates.items[i];
                if (eph_strset_contains(&proc_recheck, pid_str)) {
                    continue; /* Newly spawned process race */
                }
                pid_t pid = (pid_t)strtol(pid_str, NULL, 10);
                if (pid <= 0) continue;

                errno = 0;
                int krc = eph_raw_kill(pid, 0);
                bool alive = (krc == 0 || errno == EPERM);
                if (!alive) {
                    continue; /* Process exited race */
                }

                char artifact[256];
                char detail[512];
                char comm_path[512];
                char *comm_buf = NULL;
                snprintf(comm_path, sizeof(comm_path), "%s/%s/comm", ctx->proc_root, pid_str);
                (void)eph_raw_read_file(comm_path, &comm_buf, NULL);
                if (comm_buf) {
                    char *nl = strchr(comm_buf, '\n');
                    if (nl) *nl = '\0';
                }

                snprintf(artifact, sizeof(artifact), "pid=%s comm=%s",
                         pid_str, comm_buf ? comm_buf : "<unreadable>");
                snprintf(detail, sizeof(detail),
                         "PID %s appears in cgroup.procs and responds alive to kill(pid,0) "
                         "but is absent from raw getdents64(%s) across two passes "
                         "(indicates getdents/VFS/ftrace process hiding).",
                         pid_str, ctx->proc_root);
                eph_report_add_finding(
                    report,
                    "cv_proc_cgroup_procs",
                    EPH_ENGINE_CROSS_VIEW,
                    "T2",
                    EPH_SEV_CRITICAL,
                    "Hidden live process present in cgroup.procs but absent from /proc",
                    artifact,
                    detail);
                free(comm_buf);
            }
        } else { res->status = EPH_STATUS_DEGRADED; }
        eph_strset_free(&proc_recheck);
    }

    eph_fmt(res->status_note, sizeof(res->status_note),
            "checked %zu cgroup PIDs against %s listing (traversal %s)", cg_pids.count, ctx->proc_root,
            complete ? "completed" : "incomplete");

    eph_strset_free(&candidates);
    eph_strset_free(&cg_pids);
    eph_strset_free(&proc_entries);
    return 0;
}

/*
 * Detector 3: libc readdir() vs raw SYS_getdents64 cross-view (T9 - LD_PRELOAD)
 *
 * Userland rootkits (Azazel, Jynx, Beurk, Symbiote) interpose libc readdir()
 * while raw SYS_getdents64 bypasses libc completely. Any entry visible to
 * getdents64 on /etc (or persistent entries on /proc) that libc hides is a
 * direct indicator of userland library interposition.
 */
static int compare_dir_libc_vs_raw(const char *path,
                                   bool is_proc,
                                   eph_report_t *report) {
    eph_strset_t raw_set, libc_set;
    eph_strset_init(&raw_set);
    eph_strset_init(&libc_set);

    int rc = eph_raw_list_dir(path, &raw_set);
    if (rc < 0) {
        eph_strset_free(&raw_set);
        return rc;
    }

    DIR *d = opendir(path);
    if (!d) {
        eph_strset_free(&raw_set);
        return -errno;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        eph_strset_add(&libc_set, ent->d_name);
    }
    closedir(d);
    eph_strset_sort(&libc_set);

    for (size_t i = 0; i < raw_set.count; i++) {
        const char *name = raw_set.items[i];
        if (eph_strset_contains(&libc_set, name)) {
            continue;
        }
        /* Re-verify entry still exists via raw syscall to eliminate transient races */
        char full[640];
        snprintf(full, sizeof(full), "%s/%s", path, name);
        if (!eph_raw_path_exists(full)) {
            continue;
        }
        if (is_proc && eph_is_numeric(name)) {
            pid_t pid = (pid_t)strtol(name, NULL, 10);
            errno = 0;
            if (eph_raw_kill(pid, 0) < 0 && errno == ESRCH) {
                continue;
            }
        }

        char detail[512];
        snprintf(detail, sizeof(detail),
                 "Directory entry '%s' in %s is visible via raw SYS_getdents64 "
                 "but omitted by libc readdir() (indicates active LD_PRELOAD hooking).",
                 name, path);
        eph_report_add_finding(
            report,
            "cv_libc_vs_syscall_dir",
            EPH_ENGINE_CROSS_VIEW,
            "T9",
            EPH_SEV_CRITICAL,
            "Directory entry hidden from libc readdir() but visible to raw getdents64",
            full,
            detail);
    }

    eph_strset_free(&raw_set);
    eph_strset_free(&libc_set);
    return 0;
}

static int run_libc_vs_syscall_dir(const eph_ctx_t *ctx,
                                   eph_report_t *report,
                                   eph_detector_result_t *res) {
#ifdef EPH_STATIC_BUILD
    (void)ctx;
    (void)report;
    /* Keep the comparison implementation linked and checked in both builds. */
    (void)compare_dir_libc_vs_raw;
    res->status = EPH_STATUS_SKIPPED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "not applicable to static executable; preload artifacts are checked by pe_ld_preload");
    return 0;
#else
    int rc1 = compare_dir_libc_vs_raw(ctx->etc_root, false, report);
    int rc2 = compare_dir_libc_vs_raw(ctx->proc_root, true, report);
    if (rc1 < 0 || rc2 < 0) {
        res->status = EPH_STATUS_ERROR;
        return rc1 < 0 ? rc1 : rc2;
    }
    eph_fmt(res->status_note, sizeof(res->status_note),
            "compared libc readdir() vs raw SYS_getdents64 on %s and %s",
            ctx->etc_root, ctx->proc_root);
    return 0;
#endif
}

static const eph_detector_t g_cross_view_detectors[] = {
    {
        .id = "cv_proc_sysfs_modules",
        .name = "Proc vs Sysfs Module Cross-View",
        .description = "Detects LKMs hidden from /proc/modules but present in /sys/module",
        .engine = EPH_ENGINE_CROSS_VIEW,
        .techniques = "T1",
        .needs_root = false,
        .run = run_proc_sysfs_modules,
    },
    {
        .id = "cv_proc_cgroup_procs",
        .name = "Proc vs Cgroup Process Cross-View",
        .description = "Detects live PIDs in cgroup.procs missing from /proc listing",
        .engine = EPH_ENGINE_CROSS_VIEW,
        .techniques = "T1,T2,T4",
        .needs_root = false,
        .run = run_proc_cgroup_procs,
    },
    {
        .id = "cv_libc_vs_syscall_dir",
        .name = "Libc readdir vs Raw getdents64 Cross-View",
        .description = "Detects userland LD_PRELOAD directory filtering on /etc and /proc",
        .engine = EPH_ENGINE_CROSS_VIEW,
        .techniques = "T9",
        .needs_root = false,
        .run = run_libc_vs_syscall_dir,
    },
};

const eph_detector_t *eph_cross_view_detectors(size_t *count) {
    if (count) *count = sizeof(g_cross_view_detectors) / sizeof(g_cross_view_detectors[0]);
    return g_cross_view_detectors;
}
