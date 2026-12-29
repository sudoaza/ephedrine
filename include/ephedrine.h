#ifndef EPHEDRINE_H
#define EPHEDRINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define EPHEDRINE_VERSION "0.4.0"

/* --- Enums --- */

typedef enum {
    EPH_ENGINE_CROSS_VIEW = 0,
    EPH_ENGINE_KERNEL_INTEGRITY,
    EPH_ENGINE_BEHAVIORAL,
    EPH_ENGINE_PERSISTENCE,
    EPH_ENGINE_OUT_OF_BAND,
    EPH_ENGINE_PLATFORM,
    EPH_ENGINE_EVIDENCE,
    EPH_ENGINE_FILE_INTEGRITY,
    EPH_ENGINE_COUNT
} eph_engine_t;

typedef enum {
    EPH_SEV_INFO = 0,
    EPH_SEV_LOW,
    EPH_SEV_MEDIUM,
    EPH_SEV_HIGH,
    EPH_SEV_CRITICAL
} eph_severity_t;

typedef enum {
    EPH_STATUS_OK = 0,
    EPH_STATUS_DEGRADED,
    EPH_STATUS_SKIPPED,
    EPH_STATUS_ERROR
} eph_run_status_t;

/* --- Reusable string set (sorted dynamic array) --- */

typedef struct {
    char  **items;
    size_t  count;
    size_t  cap;
    bool    sorted;
} eph_strset_t;

void eph_strset_init(eph_strset_t *set);
void eph_strset_free(eph_strset_t *set);
int  eph_strset_add(eph_strset_t *set, const char *s);
void eph_strset_sort(eph_strset_t *set);
bool eph_strset_contains(const eph_strset_t *set, const char *s);

/* --- Built-in technique taxonomy entry --- */

typedef struct {
    const char *id;
    const char *name;
    const char *class_name;
} eph_technique_t;

/* --- Shared kallsyms table (loaded once from /proc/kallsyms or --kallsyms) --- */

typedef struct {
    uint64_t addr;
    char     type;
    char    *name;
    char    *module; /* NULL for core kernel symbols */
} eph_ksym_t;

typedef struct {
    char       *arena;       /* Raw backing buffer holding symbol/module strings */
    eph_ksym_t *syms;
    size_t      count;
    size_t      cap;
    size_t      zero_addrs;
    bool        loaded;
    bool        addrs_restricted;
    uint64_t    stext;
    uint64_t    etext;
} eph_kallsyms_t;

int  eph_kallsyms_load(eph_kallsyms_t *ks, const char *path);
void eph_kallsyms_free(eph_kallsyms_t *ks);
bool eph_kallsyms_find(const eph_kallsyms_t *ks, const char *name, uint64_t *out_addr);
const eph_ksym_t *eph_kallsyms_resolve(const eph_kallsyms_t *ks,
                                       uint64_t addr,
                                       uint64_t *out_offset);
size_t eph_kallsyms_func_size(const eph_kallsyms_t *ks, uint64_t addr, size_t max_bytes);

/* --- Native kernel memory reader (/proc/kcore, ELF64 vmcore, LiME dump) --- */

typedef enum {
    EPH_KMEM_NONE = 0,
    EPH_KMEM_ELF64,
    EPH_KMEM_LIME
} eph_kmem_kind_t;

typedef struct {
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t file_off;
    uint64_t size;
} eph_kmem_seg_t;

typedef struct {
    int             fd;
    eph_kmem_kind_t kind;
    char            path[512];
    eph_kmem_seg_t *segs;
    size_t          seg_count;
    uint16_t        machine;
    uint64_t        page_table_root;
    uint64_t        phys_text_delta; /* vaddr - paddr for LiME dumps when resolved */
    bool            has_phys_delta;
} eph_kmem_t;

int  eph_kmem_open(eph_kmem_t *km, const char *path, const eph_kallsyms_t *ks);
void eph_kmem_close(eph_kmem_t *km);
int  eph_kmem_read_paddr(const eph_kmem_t *km, uint64_t paddr, void *buf, size_t len);
void eph_kmem_set_page_table_root(eph_kmem_t *km, uint64_t paddr);
int  eph_kmem_read_vaddr(const eph_kmem_t *km, uint64_t vaddr, void *buf, size_t len);
int  eph_vmlinux_read_sym(const char *vmlinux_path,
                          const char *sym_name,
                          uint8_t *out_buf,
                          size_t max_len,
                          size_t *out_len);

/* Typed callback offsets resolved from a BTF variable's actual structure. */
int eph_btf_callbacks(const char *path, const char *variable,
                      size_t *object_size, size_t *offsets, size_t capacity,
                      size_t *count);

/* --- Findings and report --- */

typedef struct {
    char           detector_id[64];
    eph_engine_t   engine;
    char           technique_id[16];
    eph_severity_t severity;
    char           title[160];
    char           artifact[512];
    char           detail[512];
} eph_finding_t;

typedef struct {
    char             detector_id[64];
    eph_engine_t     engine;
    eph_run_status_t status;
    char             status_note[512];
    size_t           findings_count;
    double           duration_ms;
    char             source[512];
    char             verification[64];
    char             coverage[1024];
    uint64_t         observed_at;
} eph_detector_result_t;

typedef struct {
    eph_finding_t         *findings;
    size_t                 finding_count;
    size_t                 finding_cap;
    eph_detector_result_t *results;
    size_t                 result_count;
    size_t                 result_cap;
    bool                   storage_error;
} eph_report_t;

void eph_report_init(eph_report_t *report);
void eph_report_free(eph_report_t *report);
int  eph_report_add_finding(eph_report_t *report,
                            const char *detector_id,
                            eph_engine_t engine,
                            const char *technique_id,
                            eph_severity_t severity,
                            const char *title,
                            const char *artifact,
                            const char *detail);
int  eph_report_add_result(eph_report_t *report, const eph_detector_result_t *res);

/* --- Shared immutable scan context (created once in entry point) --- */

typedef struct {
    /* Configurable paths */
    char proc_root[256];
    char sys_root[256];
    char etc_root[256];
    char bpf_obj_path[256];   /* Optional override; empty uses embedded BPF object */
    char memdump_path[256];   /* Optional ELF64/LiME dump; empty uses /proc/kcore */
    char kallsyms_path[256];  /* Optional kallsyms file; empty uses /proc/kallsyms */
    char btf_path[256];       /* Matching raw kernel BTF for typed callback reads */
    char vmlinux_path[256];   /* Optional unstripped vmlinux ELF for exact text diff */

    char task_inventory_path[256];
    uint64_t page_table_root;
    char acquisition_id[128];
    char firmware_image_path[256];
    char firmware_baseline_path[256];
    char baseline_path[256];
    char baseline_digest[65];
    char filesystem_root[256];
    char evidence_path[256];
    char evidence_artifact_path[256];
    char evidence_signature_path[256];
    char evidence_key_path[256];
    char expected_nonce[128];
    char expected_device[128];
    char expected_policy[128];
    unsigned int evidence_max_age;

    char tpm_quote_path[256];
    char tpm_signature_path[256];
    char tpm_ak_path[256];
    char tpm_pcrs_path[256];
    char tpm_policy_path[256];
    char tpm_nonce[129];
    char keylime_url[512];
    char keylime_agent_id[128];
    char keylime_ca_path[256];
    char keylime_client_cert_path[256];
    char keylime_client_key_path[256];
    char keylime_api_version[16];
    char keylime_policy_digest[65];
    unsigned int keylime_max_age;
    bool keylime_requested;

    /* Runtime flags */
    int  engine_filter;       /* -1 = all, else eph_engine_t */
    char detector_filter[64]; /* "" = all */
    bool core_profile;
    bool json_output;
    bool verbose;
    bool debug;
    int  watch_seconds;       /* >=0 in --watch mode */

    /* Host metadata (populated once at init) */
    uid_t euid;
    bool  is_root;
    char  kernel_release[128];
    char  arch[128];

    /* Cached lookups (read once at init) */
    eph_strset_t   proc_modules;
    bool           proc_modules_loaded;
    eph_kallsyms_t kallsyms;
} eph_ctx_t;

void eph_ctx_defaults(eph_ctx_t *ctx);
int  eph_ctx_init(eph_ctx_t *ctx);
void eph_ctx_free(eph_ctx_t *ctx);
const eph_technique_t *eph_find_technique(const char *id);

/* --- Detector plugin contract --- */

typedef int (*eph_detector_fn)(const eph_ctx_t *ctx,
                               eph_report_t *report,
                               eph_detector_result_t *res);

typedef struct {
    const char     *id;
    const char     *name;
    const char     *description;
    eph_engine_t    engine;
    const char     *techniques;
    bool            needs_root;
    eph_detector_fn run;
} eph_detector_t;

/* --- Orchestrator & output helpers --- */

const char *eph_engine_name(eph_engine_t engine);
int         eph_engine_from_name(const char *name);
const char *eph_severity_name(eph_severity_t sev);
const char *eph_status_name(eph_run_status_t st);

bool eph_evidence_mode_requested(const eph_ctx_t *ctx, const char *id);
int  eph_validate_selection(eph_ctx_t *ctx, bool watch_mode);
bool eph_report_complete(const eph_report_t *report);
int  eph_report_exit_code(const eph_report_t *report);
void eph_json_string(const char *s, size_t max_len);
void eph_run_detectors(const eph_ctx_t *ctx, eph_report_t *report);
void eph_list_detectors(void);
void eph_list_techniques(void);
void eph_report_print_text(const eph_ctx_t *ctx, const eph_report_t *report);
void eph_report_print_json(const eph_ctx_t *ctx, const eph_report_t *report);

/* Live eBPF sensor runner (implemented in src/detectors/behavioral.c) */
int  eph_watch_bpf_sensor(const eph_ctx_t *ctx);

/* --- Raw-syscall I/O helpers (bypass userland LD_PRELOAD libc hooks) --- */

int  eph_raw_openat(int dirfd, const char *path, int flags);
bool eph_raw_path_exists(const char *path);
int  eph_raw_read_file(const char *path, char **out_buf, size_t *out_len);
int  eph_raw_list_dir(const char *path, eph_strset_t *out_names);
int  eph_raw_kill(pid_t pid, int sig);
bool eph_is_numeric(const char *s);
void eph_fmt(char *dst, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* --- Detector registration getters per engine --- */

const eph_detector_t *eph_cross_view_detectors(size_t *count);
const eph_detector_t *eph_kernel_integrity_detectors(size_t *count);
const eph_detector_t *eph_persistence_detectors(size_t *count);
const eph_detector_t *eph_behavioral_detectors(size_t *count);
const eph_detector_t *eph_out_of_band_detectors(size_t *count);
const eph_detector_t *eph_dkom_detectors(size_t *count);
const eph_detector_t *eph_platform_detectors(size_t *count);
const eph_detector_t *eph_evidence_detectors(size_t *count);
const eph_detector_t *eph_tpm_detectors(size_t *count);
const eph_detector_t *eph_keylime_detectors(size_t *count);
const eph_detector_t *eph_file_integrity_detectors(size_t *count);
int eph_sha256_fd(int fd, char hex[65]);
int eph_sha256_file(const char *path, char hex[65]);
void eph_sha256_bytes(const void *data, size_t len, char hex[65]);

#endif /* EPHEDRINE_H */
