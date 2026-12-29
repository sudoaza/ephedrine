#define _GNU_SOURCE
#include "ephedrine.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool same_appimage_mount(const char *path, const char *proc_exe) {
    if (!path || !proc_exe) return false;
    if (strncmp(path, "/tmp/.mount_", 12) != 0 ||
        strncmp(proc_exe, "/tmp/.mount_", 12) != 0) {
        return false;
    }
    const char *p_slash = strchr(path + 12, '/');
    const char *e_slash = strchr(proc_exe + 12, '/');
    if (!p_slash || !e_slash) return false;
    size_t p_len = (size_t)(p_slash - path);
    size_t e_len = (size_t)(e_slash - proc_exe);
    return p_len == e_len && strncmp(path, proc_exe, p_len) == 0;
}

static bool is_suspicious_so_path(const char *path, const char *proc_exe) {
    if (!path || *path == '\0') return false;
    if (strncmp(path, "/dev/shm/", 9) == 0 ||
        strncmp(path, "/var/tmp/", 9) == 0) {
        return true;
    }
    if (strncmp(path, "/tmp/", 5) == 0) {
        if (same_appimage_mount(path, proc_exe)) return false;
        return true;
    }
    /* Flag hidden shared object filenames (basename starts with '.') */
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (base[0] == '.') {
        return true;
    }
    return false;
}

/*
 * Mozilla's content sandbox legitimately sets LD_PRELOAD=libmozsandbox.so, but only
 * for binaries installed under their package prefixes. The exemption requires the
 * executable's real /proc/<pid>/exe path to sit under one of those prefixes, so a
 * renamed rootkit binary elsewhere (e.g. /tmp/firefox) is still flagged.
 */
static const char *const g_mozilla_prefixes[] = {
    "/usr/lib/firefox/",
    "/usr/lib64/firefox/",
    "/usr/lib/librewolf/",
    "/usr/lib/thunderbird/",
    "/usr/lib64/thunderbird/",
    "/opt/firefox/",
    "/opt/librewolf/",
    "/opt/thunderbird/",
    NULL
};

static bool is_known_benign_preload(const char *val, const char *proc_exe) {
    if (!val || !proc_exe || proc_exe[0] == '\0') return false;
    if (strcmp(val, "libmozsandbox.so") != 0) return false;
    for (size_t i = 0; g_mozilla_prefixes[i] != NULL; i++) {
        if (strncmp(proc_exe, g_mozilla_prefixes[i], strlen(g_mozilla_prefixes[i])) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Detector 1: LD_PRELOAD / /etc/ld.so.preload / suspicious mapped .so (T9)
 */
static int run_ld_preload(const eph_ctx_t *ctx,
                          eph_report_t *report,
                          eph_detector_result_t *res) {
    /* 1. /etc/ld.so.preload */
    char preload_path[512];
    snprintf(preload_path, sizeof(preload_path), "%s/ld.so.preload", ctx->etc_root);
    char *pbuf = NULL;
    size_t plen = 0;
    if (eph_raw_read_file(preload_path, &pbuf, &plen) == 0 && pbuf) {
        char *saveptr = NULL;
        for (char *line = strtok_r(pbuf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            while (*line && isspace((unsigned char)*line)) line++;
            if (*line == '\0' || *line == '#') continue;

            char detail[512];
            eph_fmt(detail, sizeof(detail),
                    "Global dynamic-linker preload entry '%s' found in %s "
                    "(classic userland rootkit vector: Azazel, Jynx, Beurk, Symbiote, TripleCross).",
                    line, preload_path);
            eph_report_add_finding(
                report,
                "pe_ld_preload",
                EPH_ENGINE_PERSISTENCE,
                "T9",
                EPH_SEV_HIGH,
                "Active entry in /etc/ld.so.preload",
                line,
                detail);
        }
        free(pbuf);
    }

    /* 2. Scan readable /proc/<pid>/environ and /proc/<pid>/maps */
    eph_strset_t proc_entries;
    eph_strset_init(&proc_entries);
    if (eph_raw_list_dir(ctx->proc_root, &proc_entries) < 0) {
        eph_strset_free(&proc_entries);
        res->status = EPH_STATUS_ERROR;
        return -EIO;
    }

    size_t scanned_env = 0;
    size_t unreadable_env = 0;
    size_t map_findings = 0;

    for (size_t i = 0; i < proc_entries.count; i++) {
        const char *pid_str = proc_entries.items[i];
        if (!eph_is_numeric(pid_str)) continue;

        char exe_link[512];
        char proc_exe[512] = {0};
        snprintf(exe_link, sizeof(exe_link), "%s/%s/exe", ctx->proc_root, pid_str);
        ssize_t exelen = readlink(exe_link, proc_exe, sizeof(proc_exe) - 1);
        if (exelen > 0) proc_exe[exelen] = '\0';

        /* Check environ for LD_PRELOAD / LD_AUDIT */
        char env_path[512];
        snprintf(env_path, sizeof(env_path), "%s/%s/environ", ctx->proc_root, pid_str);
        char *ebuf = NULL;
        size_t elen = 0;
        int env_rc = eph_raw_read_file(env_path, &ebuf, &elen);
        if (env_rc == 0 && ebuf) {
            scanned_env++;
            size_t off = 0;
            while (off < elen) {
                const char *kv = ebuf + off;
                size_t kvlen = strnlen(kv, elen - off);
                if (strncmp(kv, "LD_PRELOAD=", 11) == 0 ||
                    strncmp(kv, "LD_AUDIT=", 9) == 0) {
                    const char *val = strchr(kv, '=');
                    if (val && val[1] != '\0') {
                        bool benign = is_known_benign_preload(val + 1, proc_exe);
                        if (!benign || ctx->verbose) {
                            char artifact[512];
                            char detail[512];
                            eph_fmt(artifact, sizeof(artifact), "pid=%s exe=%s %s",
                                    pid_str, proc_exe[0] ? proc_exe : "<unknown>", kv);
                            eph_fmt(detail, sizeof(detail),
                                    "%s",
                                    benign ? "Known browser sandbox LD_PRELOAD on verified browser executable."
                                           : "Process has dynamic-linker injection variable set in environment.");
                            eph_report_add_finding(
                                report,
                                "pe_ld_preload",
                                EPH_ENGINE_PERSISTENCE,
                                "T9",
                                benign ? EPH_SEV_INFO
                                       : (is_suspicious_so_path(val + 1, proc_exe) ? EPH_SEV_HIGH : EPH_SEV_MEDIUM),
                                benign ? "Known benign sandbox LD_PRELOAD"
                                       : "Process environment contains LD_PRELOAD or LD_AUDIT",
                                artifact,
                                detail);
                        }
                    }
                }
                off += kvlen + 1;
            }
            free(ebuf);
        } else if (env_rc != -ENOENT && env_rc != -ESRCH) {
            unreadable_env++;
        }

        /* Check maps for shared objects loaded from /tmp, /dev/shm, /var/tmp, or hidden .so */
        if (map_findings >= 25) { res->status = EPH_STATUS_DEGRADED; continue; }
        char maps_path[512];
        snprintf(maps_path, sizeof(maps_path), "%s/%s/maps", ctx->proc_root, pid_str);
        char *mbuf = NULL;
        int maps_rc = eph_raw_read_file(maps_path, &mbuf, NULL);
        if (maps_rc == 0 && mbuf) {
            eph_strset_t seen_paths;
            eph_strset_init(&seen_paths);
            char *saveptr = NULL;
            for (char *line = strtok_r(mbuf, "\n", &saveptr);
                 line != NULL;
                 line = strtok_r(NULL, "\n", &saveptr)) {
                char *slash = strchr(line, '/');
                if (!slash) continue;
                if (!strstr(slash, ".so")) continue;
                if (!is_suspicious_so_path(slash, proc_exe)) continue;
                if (eph_strset_contains(&seen_paths, slash)) continue;

                eph_strset_add(&seen_paths, slash);
                map_findings++;
                char artifact[512];
                eph_fmt(artifact, sizeof(artifact), "pid=%s %s", pid_str, slash);
                eph_report_add_finding(
                    report,
                    "pe_ld_preload",
                    EPH_ENGINE_PERSISTENCE,
                    "T9",
                    EPH_SEV_HIGH,
                    "Shared object mapped from suspicious temporary or hidden path",
                    artifact,
                    "Process maps a .so library from /tmp, /dev/shm, /var/tmp, or a hidden .so filename.");
            }
            eph_strset_free(&seen_paths);
            free(mbuf);
        } else if (maps_rc != -ENOENT && maps_rc != -ESRCH) { unreadable_env++; }
    }

    if (unreadable_env > 0 || res->status == EPH_STATUS_DEGRADED) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "checked %s; scanned %zu PIDs (%zu read failures; mapping output may be limited)",
                preload_path, scanned_env, unreadable_env);
    } else {
        eph_fmt(res->status_note, sizeof(res->status_note),
                "checked %s and %zu process environments/maps",
                preload_path, scanned_env);
    }

    eph_strset_free(&proc_entries);
    return 0;
}

/*
 * Detector 2: Persistence paths (modprobe.d, modules-load.d, udev rules, temp .ko/.so) (T11)
 */
static void scan_persistence_file(const char *path,
                                  bool is_udev,
                                  eph_report_t *report) {
    char *buf = NULL;
    if (eph_raw_read_file(path, &buf, NULL) < 0 || !buf) {
        return;
    }

    char *saveptr = NULL;
    size_t lineno = 0;
    for (char *line = strtok_r(buf, "\n", &saveptr);
         line != NULL;
         line = strtok_r(NULL, "\n", &saveptr)) {
        lineno++;
        while (*line && isspace((unsigned char)*line)) line++;
        if (*line == '\0' || *line == '#') continue;

        bool suspicious = false;
        const char *reason = NULL;

        if (strstr(line, "/reptile") || strstr(line, "diamorphine") ||
            strstr(line, "kovid") || strstr(line, "volundr")) {
            suspicious = true;
            reason = "Line matches known rootkit persistence artifact name.";
        } else if (strstr(line, "/tmp/") || strstr(line, "/dev/shm/") || strstr(line, "/var/tmp/")) {
            suspicious = true;
            reason = "Loader/udev persistence rule references temporary writable directory.";
        } else if (is_udev && strstr(line, "RUN") &&
                   (strstr(line, "insmod") || strstr(line, "/bin/sh") ||
                    strstr(line, "/bin/bash") || strstr(line, "curl ") ||
                    strstr(line, "wget ") || strstr(line, "nc "))) {
            suspicious = true;
            reason = "Udev RUN directive invokes shell, insmod, or network utility (Reptile-style persistence).";
        } else if (!is_udev && strncmp(line, "install ", 8) == 0 &&
                   (strstr(line, "insmod") || strstr(line, "/bin/sh") || strstr(line, "/bin/bash"))) {
            suspicious = true;
            reason = "Modprobe install directive executes shell or direct insmod command.";
        }

        if (suspicious) {
            char artifact[256];
            snprintf(artifact, sizeof(artifact), "%s:%zu", path, lineno);
            eph_report_add_finding(
                report,
                "pe_loader_paths",
                EPH_ENGINE_PERSISTENCE,
                "T11",
                EPH_SEV_HIGH,
                "Suspicious kernel/udev persistence rule",
                artifact,
                reason);
        }
    }
    free(buf);
}

static size_t scan_persistence_dir(const char *dir, bool is_udev, eph_report_t *report) {
    eph_strset_t files;
    eph_strset_init(&files);
    if (eph_raw_list_dir(dir, &files) < 0) {
        eph_strset_free(&files);
        return 0;
    }
    for (size_t i = 0; i < files.count; i++) {
        char full[640];
        snprintf(full, sizeof(full), "%s/%s", dir, files.items[i]);
        scan_persistence_file(full, is_udev, report);
    }
    size_t n = files.count;
    eph_strset_free(&files);
    return n;
}

static void scan_temp_dir_for_modules(const char *dir, eph_report_t *report) {
    eph_strset_t files;
    eph_strset_init(&files);
    if (eph_raw_list_dir(dir, &files) < 0) {
        eph_strset_free(&files);
        return;
    }
    for (size_t i = 0; i < files.count; i++) {
        const char *name = files.items[i];
        size_t len = strlen(name);
        bool is_ko = (len > 3 && strcmp(name + len - 3, ".ko") == 0);
        bool is_so = (len > 3 && strcmp(name + len - 3, ".so") == 0);
        if (is_ko || is_so) {
            char full[640];
            snprintf(full, sizeof(full), "%s/%s", dir, name);
            eph_report_add_finding(
                report,
                "pe_loader_paths",
                EPH_ENGINE_PERSISTENCE,
                "T11",
                is_ko ? EPH_SEV_HIGH : EPH_SEV_MEDIUM,
                is_ko ? "Kernel module (.ko) found in world-writable temporary directory"
                      : "Shared object (.so) found in world-writable temporary directory",
                full,
                "Rootkits frequently stage LKMs or preload libraries in /tmp, /dev/shm, or /var/tmp.");
        }
    }
    eph_strset_free(&files);
}

static int run_loader_paths(const eph_ctx_t *ctx,
                            eph_report_t *report,
                            eph_detector_result_t *res) {
    char p_modload[512], p_modprobe[512], p_udev[512], p_modules[512];
    snprintf(p_modules,  sizeof(p_modules),  "%s/modules",        ctx->etc_root);
    snprintf(p_modload,  sizeof(p_modload),  "%s/modules-load.d", ctx->etc_root);
    snprintf(p_modprobe, sizeof(p_modprobe), "%s/modprobe.d",     ctx->etc_root);
    snprintf(p_udev,     sizeof(p_udev),     "%s/udev/rules.d",   ctx->etc_root);

    scan_persistence_file(p_modules, false, report);
    size_t n1 = scan_persistence_dir(p_modload, false, report);
    size_t n2 = scan_persistence_dir(p_modprobe, false, report);
    size_t n3 = scan_persistence_dir(p_udev, true, report);

    scan_temp_dir_for_modules("/tmp", report);
    scan_temp_dir_for_modules("/dev/shm", report);
    scan_temp_dir_for_modules("/var/tmp", report);

    snprintf(res->status_note, sizeof(res->status_note),
             "scanned modules-load.d (%zu), modprobe.d (%zu), udev/rules.d (%zu), and temp dirs",
             n1, n2, n3);
    return 0;
}

static const eph_detector_t g_persistence_detectors[] = {
    {
        .id = "pe_ld_preload",
        .name = "Dynamic Linker Hijack Check",
        .description = "Inspects /etc/ld.so.preload, process LD_PRELOAD/LD_AUDIT env, and suspicious .so maps",
        .engine = EPH_ENGINE_PERSISTENCE,
        .techniques = "T9",
        .needs_root = false,
        .run = run_ld_preload,
    },
    {
        .id = "pe_loader_paths",
        .name = "LKM & Udev Persistence Path Check",
        .description = "Audits modules-load.d, modprobe.d, udev rules, and temp dirs for rootkit persistence",
        .engine = EPH_ENGINE_PERSISTENCE,
        .techniques = "T11",
        .needs_root = false,
        .run = run_loader_paths,
    },
};

const eph_detector_t *eph_persistence_detectors(size_t *count) {
    if (count) *count = sizeof(g_persistence_detectors) / sizeof(g_persistence_detectors[0]);
    return g_persistence_detectors;
}
