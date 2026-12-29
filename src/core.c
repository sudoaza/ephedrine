#define _GNU_SOURCE
#include "ephedrine.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

/* Kernel linux_dirent64 layout for raw SYS_getdents64 */
struct eph_linux_dirent64 {
    uint64_t       d_ino;
    int64_t        d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[];
};

/* --- Built-in technique taxonomy (self-contained; matches data/techniques.yaml) --- */

static const eph_technique_t g_techniques[] = {
    {"T1",  "LKM module-list self-hiding",          "kernel_concealment"},
    {"T2",  "Syscall-table hooking",                "kernel_hooking"},
    {"T3",  "Syscall dispatcher call-site patching","kernel_hooking"},
    {"T4",  "VFS file_operations hooking",          "kernel_hooking"},
    {"T5",  "Inline function patching (KHOOK)",     "kernel_hooking"},
    {"T6",  "Ftrace hooking",                       "kernel_hooking"},
    {"T7",  "Kprobe / jprobe abuse",                "kernel_hooking"},
    {"T8",  "eBPF hooking and backdoors",           "ebpf_rootkit"},
    {"T9",  "Userland dynamic-linker hijacking",    "userland_rootkit"},
    {"T10", "io_uring syscall evasion",             "behavioral_evasion"},
    {"T11", "Rootkit persistence mechanisms",       "persistence"},
    {"T12", "Covert control channels",              "command_and_control"},
    {"T13", "Root privilege escalation hooks",      "privilege_escalation"},
    {"T14", "Kernel object and credential consistency", "dkom"},
    {"T15", "Telemetry continuity and integrity", "telemetry_integrity"},
    {"T16", "Boot integrity and security posture", "boot_integrity"},
    {"T17", "Firmware acquisition integrity", "firmware_integrity"},
    {"T18", "Hypervisor and host evidence", "host_integrity"},
    {"T19", "Trusted file baseline integrity", "file_integrity"},
    {"T20", "Executable mapping provenance", "process_memory"},
};

const eph_technique_t *eph_find_technique(const char *id) {
    if (!id) return NULL;
    for (size_t i = 0; i < sizeof(g_techniques) / sizeof(g_techniques[0]); i++) {
        if (strcmp(g_techniques[i].id, id) == 0) {
            return &g_techniques[i];
        }
    }
    return NULL;
}

/* --- Enum string mappings --- */

const char *eph_engine_name(eph_engine_t engine) {
    switch (engine) {
    case EPH_ENGINE_CROSS_VIEW:       return "cross_view";
    case EPH_ENGINE_KERNEL_INTEGRITY: return "kernel_integrity";
    case EPH_ENGINE_BEHAVIORAL:       return "behavioral";
    case EPH_ENGINE_PERSISTENCE:      return "persistence";
    case EPH_ENGINE_OUT_OF_BAND:      return "out_of_band";
    case EPH_ENGINE_PLATFORM: return "platform";
    case EPH_ENGINE_EVIDENCE: return "evidence";
    case EPH_ENGINE_FILE_INTEGRITY: return "file_integrity";
    default:                          return "unknown";
    }
}

int eph_engine_from_name(const char *name) {
    if (!name) return -1;
    for (int i = 0; i < EPH_ENGINE_COUNT; i++) {
        if (strcmp(name, eph_engine_name((eph_engine_t)i)) == 0) {
            return i;
        }
    }
    return -1;
}

const char *eph_severity_name(eph_severity_t sev) {
    switch (sev) {
    case EPH_SEV_INFO:     return "INFO";
    case EPH_SEV_LOW:      return "LOW";
    case EPH_SEV_MEDIUM:   return "MEDIUM";
    case EPH_SEV_HIGH:     return "HIGH";
    case EPH_SEV_CRITICAL: return "CRITICAL";
    default:               return "UNKNOWN";
    }
}

const char *eph_status_name(eph_run_status_t st) {
    switch (st) {
    case EPH_STATUS_OK:       return "OK";
    case EPH_STATUS_DEGRADED: return "DEGRADED";
    case EPH_STATUS_SKIPPED:  return "SKIPPED";
    case EPH_STATUS_ERROR:    return "ERROR";
    default:                  return "UNKNOWN";
    }
}

/* --- String set --- */

void eph_strset_init(eph_strset_t *set) {
    memset(set, 0, sizeof(*set));
}

void eph_strset_free(eph_strset_t *set) {
    if (!set) return;
    for (size_t i = 0; i < set->count; i++) {
        free(set->items[i]);
    }
    free(set->items);
    memset(set, 0, sizeof(*set));
}

int eph_strset_add(eph_strset_t *set, const char *s) {
    if (!set || !s) return -EINVAL;
    if (set->count == set->cap) {
        size_t new_cap = set->cap ? set->cap * 2 : 64;
        char **grown = realloc(set->items, new_cap * sizeof(char *));
        if (!grown) return -ENOMEM;
        set->items = grown;
        set->cap = new_cap;
    }
    char *dup = strdup(s);
    if (!dup) return -ENOMEM;
    set->items[set->count++] = dup;
    set->sorted = false;
    return 0;
}

static int cmp_strptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

void eph_strset_sort(eph_strset_t *set) {
    if (!set || set->count < 2) {
        if (set) set->sorted = true;
        return;
    }
    qsort(set->items, set->count, sizeof(char *), cmp_strptr);
    size_t write_idx = 1;
    for (size_t i = 1; i < set->count; i++) {
        if (strcmp(set->items[i], set->items[write_idx - 1]) == 0) {
            free(set->items[i]);
        } else {
            set->items[write_idx++] = set->items[i];
        }
    }
    set->count = write_idx;
    set->sorted = true;
}

bool eph_strset_contains(const eph_strset_t *set, const char *s) {
    if (!set || !s || set->count == 0) return false;
    if (set->sorted) {
        const char *key = s;
        return bsearch(&key, set->items, set->count, sizeof(char *), cmp_strptr) != NULL;
    }
    for (size_t i = 0; i < set->count; i++) {
        if (strcmp(set->items[i], s) == 0) return true;
    }
    return false;
}

/* --- Raw syscall I/O helpers --- */

int eph_raw_openat(int dirfd, const char *path, int flags) {
    long fd = syscall(SYS_openat, dirfd, path, flags | O_CLOEXEC, 0);
    return (int)fd;
}

bool eph_raw_path_exists(const char *path) {
    return syscall(SYS_faccessat, AT_FDCWD, path, F_OK) == 0;
}

int eph_raw_kill(pid_t pid, int sig) {
    return (int)syscall(SYS_kill, pid, sig);
}

int eph_raw_read_file(const char *path, char **out_buf, size_t *out_len) {
    if (!path || !out_buf) return -EINVAL;
    *out_buf = NULL;
    if (out_len) *out_len = 0;

    int fd = eph_raw_openat(AT_FDCWD, path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -errno;

    size_t cap = 4096;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        syscall(SYS_close, fd);
        return -ENOMEM;
    }

    for (;;) {
        if (len + 4096 >= cap) {
            if (cap >= (64u * 1024u * 1024u)) {
                free(buf);
                syscall(SYS_close, fd);
                return -EFBIG;
            }
            size_t new_cap = cap * 2;
            char *grown = realloc(buf, new_cap);
            if (!grown) {
                free(buf);
                syscall(SYS_close, fd);
                return -ENOMEM;
            }
            buf = grown;
            cap = new_cap;
        }
        long n = syscall(SYS_read, fd, buf + len, cap - len - 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            int err = -errno;
            free(buf);
            syscall(SYS_close, fd);
            return err;
        }
        if (n == 0) break;
        len += (size_t)n;
    }

    syscall(SYS_close, fd);
    buf[len] = '\0';
    *out_buf = buf;
    if (out_len) *out_len = len;
    return 0;
}

int eph_raw_list_dir(const char *path, eph_strset_t *out_names) {
    if (!path || !out_names) return -EINVAL;

    int fd = eph_raw_openat(AT_FDCWD, path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return -errno;

    char buf[32768];
    for (;;) {
        long nread = syscall(SYS_getdents64, fd, buf, sizeof(buf));
        if (nread < 0) {
            int err = -errno;
            syscall(SYS_close, fd);
            return err;
        }
        if (nread == 0) break;

        long bpos = 0;
        while (bpos < nread) {
            struct eph_linux_dirent64 *d = (struct eph_linux_dirent64 *)(buf + bpos);
            if (d->d_reclen == 0) break;
            if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
                int rc = eph_strset_add(out_names, d->d_name);
                if (rc < 0) {
                    syscall(SYS_close, fd);
                    return rc;
                }
            }
            bpos += d->d_reclen;
        }
    }

    syscall(SYS_close, fd);
    eph_strset_sort(out_names);
    return 0;
}

bool eph_is_numeric(const char *s) {
    if (!s || *s == '\0') return false;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
    }
    return true;
}

void eph_fmt(char *dst, size_t cap, const char *fmt, ...) {
    if (!dst || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
}

/* --- Report management --- */

void eph_report_init(eph_report_t *report) {
    memset(report, 0, sizeof(*report));
}

void eph_report_free(eph_report_t *report) {
    if (!report) return;
    free(report->findings);
    free(report->results);
    memset(report, 0, sizeof(*report));
}

int eph_report_add_finding(eph_report_t *report,
                           const char *detector_id,
                           eph_engine_t engine,
                           const char *technique_id,
                           eph_severity_t severity,
                           const char *title,
                           const char *artifact,
                           const char *detail) {
    if (!report) return -EINVAL;
    if (report->finding_count == report->finding_cap) {
        size_t new_cap = report->finding_cap ? report->finding_cap * 2 : 32;
        eph_finding_t *grown = realloc(report->findings, new_cap * sizeof(*grown));
        if (!grown) { report->storage_error = true; return -ENOMEM; }
        report->findings = grown;
        report->finding_cap = new_cap;
    }
    eph_finding_t *f = &report->findings[report->finding_count++];
    memset(f, 0, sizeof(*f));
    eph_fmt(f->detector_id, sizeof(f->detector_id), "%s", detector_id ? detector_id : "");
    f->engine = engine;
    eph_fmt(f->technique_id, sizeof(f->technique_id), "%s", technique_id ? technique_id : "");
    f->severity = severity;
    eph_fmt(f->title, sizeof(f->title), "%s", title ? title : "");
    eph_fmt(f->artifact, sizeof(f->artifact), "%s", artifact ? artifact : "");
    eph_fmt(f->detail, sizeof(f->detail), "%s", detail ? detail : "");
    return 0;
}

int eph_report_add_result(eph_report_t *report, const eph_detector_result_t *res) {
    if (!report || !res) return -EINVAL;
    if (report->result_count == report->result_cap) {
        size_t new_cap = report->result_cap ? report->result_cap * 2 : 16;
        eph_detector_result_t *grown = realloc(report->results, new_cap * sizeof(*grown));
        if (!grown) { report->storage_error = true; return -ENOMEM; }
        report->results = grown;
        report->result_cap = new_cap;
    }
    report->results[report->result_count++] = *res;
    return 0;
}

/* --- Load /proc/modules once into shared context --- */

static int load_proc_modules(eph_ctx_t *ctx) {
    char path[512];
    snprintf(path, sizeof(path), "%s/modules", ctx->proc_root);

    char *buf = NULL;
    size_t len = 0;
    int rc = eph_raw_read_file(path, &buf, &len);
    if (rc < 0) return rc;

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr);
         line != NULL;
         line = strtok_r(NULL, "\n", &saveptr)) {
        char *sp = strchr(line, ' ');
        if (sp) *sp = '\0';
        if (*line != '\0') {
            eph_strset_add(&ctx->proc_modules, line);
        }
    }
    free(buf);
    eph_strset_sort(&ctx->proc_modules);
    ctx->proc_modules_loaded = true;
    return 0;
}

/* --- Context lifecycle --- */

enum { EVIDENCE_RECEIPT = 1, EVIDENCE_QUOTE = 2, EVIDENCE_KEYLIME = 4 };

static unsigned evidence_inputs(const eph_ctx_t *ctx) {
    unsigned modes = 0;
    if (ctx->evidence_path[0] || ctx->evidence_signature_path[0] || ctx->evidence_key_path[0] ||
        ctx->expected_nonce[0] || ctx->expected_device[0] || ctx->expected_policy[0] || ctx->evidence_artifact_path[0]) modes |= EVIDENCE_RECEIPT;
    if (ctx->tpm_quote_path[0] || ctx->tpm_signature_path[0] || ctx->tpm_ak_path[0] ||
        ctx->tpm_pcrs_path[0] || ctx->tpm_policy_path[0] || ctx->tpm_nonce[0]) modes |= EVIDENCE_QUOTE;
    if (ctx->keylime_requested || ctx->keylime_url[0] || ctx->keylime_agent_id[0] || ctx->keylime_ca_path[0] ||
        ctx->keylime_client_cert_path[0] || ctx->keylime_client_key_path[0] || ctx->keylime_policy_digest[0]) modes |= EVIDENCE_KEYLIME;
    return modes;
}

static unsigned evidence_metadata_mode(const eph_ctx_t *ctx) {
    unsigned modes = evidence_inputs(ctx);
    if (modes) return modes;
    if (!strcmp(ctx->detector_filter, "ev_tpm_quote")) return EVIDENCE_QUOTE;
    if (!strcmp(ctx->detector_filter, "ev_keylime_live")) return EVIDENCE_KEYLIME;
    if (!strcmp(ctx->detector_filter, "ev_signed_receipt")) return EVIDENCE_RECEIPT;
    return 0;
}

void eph_ctx_defaults(eph_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    snprintf(ctx->proc_root, sizeof(ctx->proc_root), "/proc");
    snprintf(ctx->sys_root, sizeof(ctx->sys_root), "/sys");
    snprintf(ctx->etc_root, sizeof(ctx->etc_root), "/etc");
    ctx->engine_filter = -1;
    ctx->evidence_max_age = 300;
    ctx->keylime_max_age = 300;
    eph_fmt(ctx->keylime_api_version, sizeof(ctx->keylime_api_version), "2.4");
    eph_fmt(ctx->filesystem_root, sizeof(ctx->filesystem_root), "/");
}

int eph_ctx_init(eph_ctx_t *ctx) {
    if (!ctx) return -EINVAL;

    ctx->euid = geteuid();
    ctx->is_root = (ctx->euid == 0);

    if (ctx->memdump_path[0]) {
        eph_fmt(ctx->kernel_release, sizeof(ctx->kernel_release), "offline (see acquisition metadata)");
        eph_fmt(ctx->arch, sizeof(ctx->arch), "from memory image");
        eph_strset_init(&ctx->proc_modules);
        return eph_kallsyms_load(&ctx->kallsyms, ctx->kallsyms_path);
    }

    if (ctx->engine_filter == EPH_ENGINE_EVIDENCE || !strncmp(ctx->detector_filter, "ev_", 3)) {
        unsigned mode = evidence_metadata_mode(ctx);
        const char *description = mode == EVIDENCE_QUOTE ? "native TPM quote verification" :
            mode == EVIDENCE_KEYLIME ? "live Keylime verifier observation" :
            mode == EVIDENCE_RECEIPT ? "external verifier statement" :
            mode ? "multiple evidence sources" : "evidence verification inputs not configured";
        eph_fmt(ctx->kernel_release, sizeof(ctx->kernel_release), "%s", description);
        eph_fmt(ctx->arch, sizeof(ctx->arch), "not asserted by collector");
        eph_strset_init(&ctx->proc_modules);
        return 0;
    }

    struct utsname uts;
    if (uname(&uts) == 0) {
        snprintf(ctx->kernel_release, sizeof(ctx->kernel_release), "%s", uts.release);
        snprintf(ctx->arch, sizeof(ctx->arch), "%s", uts.machine);
    } else {
        snprintf(ctx->kernel_release, sizeof(ctx->kernel_release), "unknown");
        snprintf(ctx->arch, sizeof(ctx->arch), "unknown");
    }

    eph_strset_init(&ctx->proc_modules);
    int rc = load_proc_modules(ctx);
    if (rc < 0 && ctx->debug) {
        fprintf(stderr, "[debug] failed to load %s/modules: %s\n",
                ctx->proc_root, strerror(-rc));
    }

    char ks_path[512];
    if (ctx->kallsyms_path[0] != '\0') {
        snprintf(ks_path, sizeof(ks_path), "%s", ctx->kallsyms_path);
    } else {
        snprintf(ks_path, sizeof(ks_path), "%s/kallsyms", ctx->proc_root);
    }
    rc = eph_kallsyms_load(&ctx->kallsyms, ks_path);
    if (rc < 0 && ctx->debug) {
        fprintf(stderr, "[debug] failed to load kallsyms from %s: %s\n",
                ks_path, strerror(-rc));
    }
    return 0;
}

void eph_ctx_free(eph_ctx_t *ctx) {
    if (!ctx) return;
    eph_strset_free(&ctx->proc_modules);
    eph_kallsyms_free(&ctx->kallsyms);
}

/* --- Detector registry & orchestration --- */

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

typedef const eph_detector_t *(*eph_registry_fn)(size_t *count);

static const eph_registry_fn g_registries[] = {
    eph_cross_view_detectors,
    eph_kernel_integrity_detectors,
    eph_persistence_detectors,
    eph_behavioral_detectors,
    eph_out_of_band_detectors,
    eph_dkom_detectors,
    eph_platform_detectors,
    eph_evidence_detectors,
    eph_tpm_detectors,
    eph_keylime_detectors,
    eph_file_integrity_detectors,
};

bool eph_evidence_mode_requested(const eph_ctx_t *ctx, const char *id) {
    if (!strcmp(ctx->detector_filter, id)) return true;
    if (ctx->engine_filter != EPH_ENGINE_EVIDENCE) return false;
    unsigned modes = evidence_inputs(ctx);
    if (!modes) return true;
    if (!strcmp(id, "ev_signed_receipt")) return (modes & EVIDENCE_RECEIPT) != 0;
    if (!strcmp(id, "ev_tpm_quote")) return (modes & EVIDENCE_QUOTE) != 0;
    if (!strcmp(id, "ev_keylime_live")) return (modes & EVIDENCE_KEYLIME) != 0;
    return false;
}

static bool selected(const eph_ctx_t *ctx, const eph_detector_t *detector) {
    if (ctx->core_profile && (detector->engine >= EPH_ENGINE_PLATFORM || !strncmp(detector->id, "dkom_", 5))) return false;
    if (ctx->engine_filter >= 0 && ctx->engine_filter != (int)detector->engine) return false;
    return !ctx->detector_filter[0] || !strcmp(ctx->detector_filter, detector->id);
}

int eph_validate_selection(eph_ctx_t *ctx, bool watch_mode) {
    if (ctx->memdump_path[0]) {
        if (watch_mode || !ctx->kallsyms_path[0] ||
            (ctx->engine_filter >= 0 && ctx->engine_filter != EPH_ENGINE_OUT_OF_BAND)) return -EINVAL;
        ctx->engine_filter = EPH_ENGINE_OUT_OF_BAND;
    } else if (ctx->kallsyms_path[0]) {
        /* Saved symbols must never be compared with the analysis host's modules. */
        if (watch_mode || (ctx->engine_filter >= 0 && ctx->engine_filter != EPH_ENGINE_OUT_OF_BAND)) return -EINVAL;
        ctx->engine_filter = EPH_ENGINE_OUT_OF_BAND;
    }
    if (watch_mode && (ctx->detector_filter[0] || ctx->engine_filter >= 0 || ctx->baseline_path[0] || ctx->evidence_path[0] || ctx->firmware_image_path[0] || ctx->firmware_baseline_path[0] || ctx->evidence_artifact_path[0])) return -EINVAL;
    if ((ctx->task_inventory_path[0] || ctx->page_table_root) && !ctx->memdump_path[0]) return -EINVAL;
    if (ctx->task_inventory_path[0] && !ctx->acquisition_id[0]) return -EINVAL;
    if (ctx->core_profile && (ctx->task_inventory_path[0] || ctx->baseline_path[0] || ctx->evidence_path[0] || ctx->firmware_image_path[0] || ctx->firmware_baseline_path[0])) return -EINVAL;
    if (ctx->baseline_path[0] != 0 && !ctx->baseline_digest[0]) return -EINVAL;
    if (!ctx->baseline_path[0] && ctx->baseline_digest[0]) return -EINVAL;
    if (ctx->baseline_digest[0]) {
        if (strlen(ctx->baseline_digest) != 64) return -EINVAL;
        for (size_t i = 0; i < 64; i++) if (!isxdigit((unsigned char)ctx->baseline_digest[i])) return -EINVAL;
    }
    if ((ctx->evidence_artifact_path[0] || ctx->evidence_signature_path[0] || ctx->evidence_key_path[0] || ctx->expected_nonce[0] || ctx->expected_device[0] || ctx->expected_policy[0]) && !ctx->evidence_path[0]) return -EINVAL;
    unsigned modes = evidence_inputs(ctx);
    bool tpm_configured = (modes & EVIDENCE_QUOTE) != 0;
    bool keylime_configured = (modes & EVIDENCE_KEYLIME) != 0;
    if ((ctx->core_profile || watch_mode) && (tpm_configured || keylime_configured)) return -EINVAL;
    size_t matches = 0;
    bool tpm_selected=false, keylime_selected=false;
    bool baseline_selected=false, evidence_selected=false, firmware_selected=false, tasks_selected=false;
    for (size_t r = 0; r < sizeof(g_registries) / sizeof(g_registries[0]); r++) {
        size_t n = 0;
        const eph_detector_t *d = g_registries[r](&n);
        for (size_t i = 0; i < n; i++) {
            if (!selected(ctx, &d[i])) continue;
            matches++;
            tpm_selected |= !strcmp(d[i].id, "ev_tpm_quote");
            keylime_selected |= !strcmp(d[i].id, "ev_keylime_live");
            baseline_selected |= !strcmp(d[i].id, "fi_file_baseline");
            evidence_selected |= !strcmp(d[i].id, "ev_signed_receipt");
            firmware_selected |= !strcmp(d[i].id, "pl_firmware_integrity");
            tasks_selected |= !strcmp(d[i].id, "dkom_task_consistency");
        }
    }
    if ((tpm_configured && !tpm_selected) || (keylime_configured && !keylime_selected)) return -EINVAL;
    if ((ctx->baseline_path[0] && !baseline_selected) || (ctx->evidence_path[0] && !evidence_selected) ||
        ((ctx->firmware_image_path[0] || ctx->firmware_baseline_path[0]) && !firmware_selected) ||
        (ctx->task_inventory_path[0] && !tasks_selected)) return -EINVAL;
    return matches ? 0 : -EINVAL;
}

bool eph_report_complete(const eph_report_t *report) {
    if (!report->result_count || report->storage_error) return false;
    for (size_t i = 0; i < report->result_count; i++) {
        if (report->results[i].status == EPH_STATUS_ERROR ||
            report->results[i].status == EPH_STATUS_DEGRADED) return false;
    }
    return true;
}

int eph_report_exit_code(const eph_report_t *report) {
    int code = eph_report_complete(report) ? 0 : 1;
    for (size_t i = 0; i < report->finding_count; i++) {
        if (report->findings[i].severity >= EPH_SEV_HIGH) { code |= 2; break; }
    }
    return code;
}

void eph_list_detectors(void) {
    printf("%-28s %-18s %-14s %-5s %s\n",
           "DETECTOR ID", "ENGINE", "TECHNIQUES", "ROOT", "DESCRIPTION");
    printf("%-28s %-18s %-14s %-5s %s\n",
           "----------------------------", "------------------",
           "--------------", "-----", "-----------");
    for (size_t r = 0; r < sizeof(g_registries) / sizeof(g_registries[0]); r++) {
        size_t count = 0;
        const eph_detector_t *dets = g_registries[r](&count);
        for (size_t i = 0; i < count; i++) {
            printf("%-28s %-18s %-14s %-5s %s\n",
                   dets[i].id,
                   eph_engine_name(dets[i].engine),
                   dets[i].techniques,
                   dets[i].needs_root ? "yes" : "no",
                   dets[i].description);
        }
    }
}

void eph_list_techniques(void) {
    printf("%-6s %-24s %s\n", "ID", "CLASS", "NAME");
    printf("%-6s %-24s %s\n", "------", "------------------------", "----");
    for (size_t i = 0; i < sizeof(g_techniques) / sizeof(g_techniques[0]); i++) {
        printf("%-6s %-24s %s\n",
               g_techniques[i].id,
               g_techniques[i].class_name,
               g_techniques[i].name);
    }
}

void eph_run_detectors(const eph_ctx_t *ctx, eph_report_t *report) {
    for (size_t r = 0; r < sizeof(g_registries) / sizeof(g_registries[0]); r++) {
        size_t count = 0;
        const eph_detector_t *dets = g_registries[r](&count);
        for (size_t i = 0; i < count; i++) {
            const eph_detector_t *det = &dets[i];

            if (!selected(ctx, det)) continue;

            eph_detector_result_t res;
            memset(&res, 0, sizeof(res));
            eph_fmt(res.detector_id, sizeof(res.detector_id), "%s", det->id);
            res.engine = det->engine;
            res.status = EPH_STATUS_OK;
            eph_fmt(res.source, sizeof(res.source), "%s", ctx->memdump_path[0] ? ctx->memdump_path : "live_host");
            eph_fmt(res.verification, sizeof(res.verification), "%s", ctx->memdump_path[0] ? "snapshot_observation" : "local_observation");
            eph_fmt(res.coverage, sizeof(res.coverage), "%s", det->description);
            res.observed_at = (uint64_t)time(NULL);

            size_t before = report->finding_count;
            double t0 = now_ms();
            if (ctx->debug) {
                fprintf(stderr, "[debug] running detector %s (%s)\n",
                        det->id, eph_engine_name(det->engine));
            }
            int rc = det->run(ctx, report, &res);
            res.duration_ms = now_ms() - t0;
            res.findings_count = report->finding_count - before;
            if (rc < 0 && res.status == EPH_STATUS_OK) {
                res.status = EPH_STATUS_ERROR;
                if (res.status_note[0] == '\0') {
                    eph_fmt(res.status_note, sizeof(res.status_note),
                            "error: %s", strerror(-rc));
                }
            }
            eph_report_add_result(report, &res);
        }
    }
}

/* --- Text and JSON output --- */

void eph_report_print_text(const eph_ctx_t *ctx, const eph_report_t *report) {
    printf("Ephedrine %s | kernel %s (%s) | euid=%u (%s)\n",
           EPHEDRINE_VERSION,
           ctx->kernel_release,
           ctx->arch,
           (unsigned)ctx->euid,
           ctx->is_root ? "privileged" : "unprivileged - some checks degraded");
    printf("========================================================================\n");
    printf("Profile %s acquisition ", ctx->core_profile ? "core" : "all");
    eph_json_string(ctx->acquisition_id, sizeof(ctx->acquisition_id));
    printf("\n");

    printf("\nDetectors (%zu run):\n", report->result_count);
    for (size_t i = 0; i < report->result_count; i++) {
        const eph_detector_result_t *r = &report->results[i];
        printf("  [%-8s] %-26s (%-16s) findings=%zu  %.1fms",
               eph_status_name(r->status),
               r->detector_id,
               eph_engine_name(r->engine),
               r->findings_count,
               r->duration_ms);
        if (r->status_note[0] != '\0') {
            printf("  -- %s", r->status_note);
        }
        printf("\n");
        if (ctx->verbose) {
            printf("    source "); eph_json_string(r->source, sizeof(r->source));
            printf(" verification "); eph_json_string(r->verification, sizeof(r->verification));
            printf(" observed_at=%llu\n    coverage ", (unsigned long long)r->observed_at);
            eph_json_string(r->coverage, sizeof(r->coverage));
            printf("\n");
        }
    }

    size_t sev_counts[5] = {0};
    for (size_t i = 0; i < report->finding_count; i++) {
        if ((int)report->findings[i].severity >= 0 &&
            report->findings[i].severity <= EPH_SEV_CRITICAL) {
            sev_counts[report->findings[i].severity]++;
        }
    }

    printf("\nScan complete: %s\n", eph_report_complete(report) ? "yes" : "no");
    printf("\nFindings (%zu total: CRITICAL=%zu HIGH=%zu MEDIUM=%zu LOW=%zu INFO=%zu):\n",
           report->finding_count,
           sev_counts[EPH_SEV_CRITICAL],
           sev_counts[EPH_SEV_HIGH],
           sev_counts[EPH_SEV_MEDIUM],
           sev_counts[EPH_SEV_LOW],
           sev_counts[EPH_SEV_INFO]);

    if (report->finding_count == 0) {
        printf("  None.\n");
        return;
    }

    for (size_t i = 0; i < report->finding_count; i++) {
        const eph_finding_t *f = &report->findings[i];
        const eph_technique_t *tech = eph_find_technique(f->technique_id);
        printf("\n  [%s] %s (%s%s%s) via %s\n",
               eph_severity_name(f->severity),
               f->title,
               f->technique_id,
               tech ? ": " : "",
               tech ? tech->name : "",
               f->detector_id);
        if (f->artifact[0] != '\0') {
            printf("    artifact: %s\n", f->artifact);
        }
        if (f->detail[0] != '\0') {
            printf("    detail:   %s\n", f->detail);
        }
    }
    printf("\n");
}

static size_t json_utf8_width(const unsigned char *p, size_t remaining) {
    size_t width = *p >= 0xc2 && *p <= 0xdf ? 2 :
                   *p >= 0xe0 && *p <= 0xef ? 3 :
                   *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
    if (!width || width > remaining) return 0;
    for (size_t i = 1; i < width; i++) {
        if (p[i] < 0x80 || p[i] > 0xbf) return 0;
    }
    if ((*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] >= 0xa0) ||
        (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] >= 0x90)) return 0;
    return width;
}

void eph_json_string(const char *s, size_t max_len) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; max_len && *p; p++, max_len--) {
            switch (*p) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout);  break;
            case '\f': fputs("\\f", stdout);  break;
            case '\n': fputs("\\n", stdout);  break;
            case '\r': fputs("\\r", stdout);  break;
            case '\t': fputs("\\t", stdout);  break;
            default:
                if (*p < 0x20) {
                    printf("\\u%04x", *p);
                } else if (*p >= 0x80) {
                    size_t width = json_utf8_width(p, max_len);
                    if (width) {
                        fwrite(p, 1, width, stdout);
                        p += width - 1;
                        max_len -= width - 1;
                    } else {
                        /* Linux names may contain arbitrary non-UTF-8 bytes. */
                        printf("\\u%04x", *p);
                    }
                } else {
                    putchar((int)*p);
                }
                break;
            }
        }
    }
    putchar('"');
}

static void print_json_escaped(const char *s) { eph_json_string(s, SIZE_MAX); }

void eph_report_print_json(const eph_ctx_t *ctx, const eph_report_t *report) {
    printf("{\n");
    printf("  \"version\": "); print_json_escaped(EPHEDRINE_VERSION); printf(",\n");
    printf("  \"kernel\": "); print_json_escaped(ctx->kernel_release); printf(",\n");
    printf("  \"arch\": "); print_json_escaped(ctx->arch); printf(",\n");
    printf("  \"euid\": %u,\n", (unsigned)ctx->euid);
    printf("  \"privileged\": %s,\n", ctx->is_root ? "true" : "false");

    printf("  \"profile\": "); print_json_escaped(ctx->core_profile ? "core" : "all"); printf(",\n");
    printf("  \"complete\": %s,\n", eph_report_complete(report) ? "true" : "false");
    printf("  \"exit_code\": %d,\n", eph_report_exit_code(report));
    printf("  \"acquisition_id\": "); print_json_escaped(ctx->acquisition_id); printf(",\n");
    bool evidence_only = ctx->engine_filter == EPH_ENGINE_EVIDENCE || !strncmp(ctx->detector_filter, "ev_", 3);
    unsigned mode = evidence_metadata_mode(ctx);
    const char *scope = mode == EVIDENCE_QUOTE ? "native_quote" : mode == EVIDENCE_KEYLIME ? "live_keylime" :
        mode == EVIDENCE_RECEIPT ? "external_statement" : mode ? "multiple_evidence_sources" : "unconfigured_evidence";
    const char *source = mode == EVIDENCE_QUOTE ? ctx->tpm_quote_path : mode == EVIDENCE_KEYLIME ? ctx->keylime_url :
        mode == EVIDENCE_RECEIPT ? ctx->evidence_path : mode ? "multiple_sources" : "";
    printf("  \"metadata_scope\": "); print_json_escaped(ctx->memdump_path[0] ? "offline_acquisition" :
        evidence_only ? scope : "analysis_host"); printf(",\n");
    printf("  \"source\": "); print_json_escaped(ctx->memdump_path[0] ? ctx->memdump_path :
        evidence_only ? source : evidence_inputs(ctx) ? "multiple_sources" : "live"); printf(",\n");
    printf("  \"detectors\": [\n");
    for (size_t i = 0; i < report->result_count; i++) {
        const eph_detector_result_t *r = &report->results[i];
        printf("    {\"id\": "); print_json_escaped(r->detector_id);
        printf(", \"engine\": "); print_json_escaped(eph_engine_name(r->engine));
        printf(", \"status\": "); print_json_escaped(eph_status_name(r->status));
        printf(", \"findings\": %zu, \"duration_ms\": %.2f, \"note\": ",
               r->findings_count, r->duration_ms);
        print_json_escaped(r->status_note);
        printf(", \"source\": "); print_json_escaped(r->source);
        printf(", \"verification\": "); print_json_escaped(r->verification);
        printf(", \"coverage\": "); print_json_escaped(r->coverage);
        printf(", \"observed_at\": %llu", (unsigned long long)r->observed_at);
        printf("}%s\n", (i + 1 < report->result_count) ? "," : "");
    }
    printf("  ],\n");

    printf("  \"findings\": [\n");
    for (size_t i = 0; i < report->finding_count; i++) {
        const eph_finding_t *f = &report->findings[i];
        printf("    {\"detector\": "); print_json_escaped(f->detector_id);
        printf(", \"engine\": "); print_json_escaped(eph_engine_name(f->engine));
        printf(", \"technique\": "); print_json_escaped(f->technique_id);
        printf(", \"severity\": "); print_json_escaped(eph_severity_name(f->severity));
        printf(", \"title\": "); print_json_escaped(f->title);
        printf(", \"artifact\": "); print_json_escaped(f->artifact);
        printf(", \"detail\": "); print_json_escaped(f->detail);
        printf("}%s\n", (i + 1 < report->finding_count) ? "," : "");
    }
    printf("  ]\n");
    printf("}\n");
}
