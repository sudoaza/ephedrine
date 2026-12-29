#define _GNU_SOURCE
#include "ephedrine.h"
#include "eph_events.h"

#include <elf.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

extern const unsigned char eph_sensor_bpf_start[];
extern const unsigned char eph_sensor_bpf_end[];

/*
 * Detector 1: Kernel thread lineage anomaly check (T5, T6, T12)
 */
static int run_kthread_lineage(const eph_ctx_t *ctx,
                               eph_report_t *report,
                               eph_detector_result_t *res) {
    eph_strset_t proc_entries;
    eph_strset_init(&proc_entries);
    if (eph_raw_list_dir(ctx->proc_root, &proc_entries) < 0) {
        eph_strset_free(&proc_entries);
        res->status = EPH_STATUS_ERROR;
        return -EIO;
    }

    size_t checked = 0, unreadable_status = 0;
    for (size_t i = 0; i < proc_entries.count; i++) {
        const char *pid_str = proc_entries.items[i];
        if (!eph_is_numeric(pid_str)) continue;
        checked++;

        char status_path[512];
        snprintf(status_path, sizeof(status_path), "%s/%s/status", ctx->proc_root, pid_str);
        char *sbuf = NULL;
        int status_rc = eph_raw_read_file(status_path, &sbuf, NULL);
        if (status_rc < 0 || !sbuf) {
            if (status_rc != -ENOENT && status_rc != -ESRCH) unreadable_status++;
            continue;
        }

        long ppid = -1;
        bool has_vmsize = false;
        char name[64] = {0};

        char *saveptr = NULL;
        for (char *line = strtok_r(sbuf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            if (strncmp(line, "Name:\t", 6) == 0) {
                snprintf(name, sizeof(name), "%s", line + 6);
            } else if (strncmp(line, "PPid:\t", 6) == 0) {
                ppid = strtol(line + 6, NULL, 10);
            } else if (strncmp(line, "VmSize:", 7) == 0) {
                has_vmsize = true;
            }
        }
        free(sbuf);

        if (ppid == 2 && has_vmsize) {
            char cmd_path[512];
            snprintf(cmd_path, sizeof(cmd_path), "%s/%s/cmdline", ctx->proc_root, pid_str);
            char *cbuf = NULL;
            size_t clen = 0;
            (void)eph_raw_read_file(cmd_path, &cbuf, &clen);
            if (cbuf && clen > 0) {
                for (size_t k = 0; k + 1 < clen; k++) {
                    if (cbuf[k] == '\0') cbuf[k] = ' ';
                }
            }

            char artifact[512];
            char detail[512];
            eph_fmt(artifact, sizeof(artifact), "pid=%s name=%s ppid=2", pid_str, name);
            eph_fmt(detail, sizeof(detail),
                    "Process with userland memory (VmSize present) has kthreadd (PID 2) as parent "
                    "(cmdline='%s'). Kernel threads spawning userland shells is an indicator of "
                    "Reptile/PUMAKIT-style kernel backdoors.",
                    (cbuf && cbuf[0]) ? cbuf : "<empty>");
            eph_report_add_finding(
                report,
                "bh_kthread_lineage",
                EPH_ENGINE_BEHAVIORAL,
                "T12",
                EPH_SEV_HIGH,
                "Userland process spawned directly under kthreadd (PID 2)",
                artifact,
                detail);
            free(cbuf);
        }
    }

    if (unreadable_status) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
            "inspected lineage for %zu processes (%zu status reads failed)", checked, unreadable_status);
    eph_strset_free(&proc_entries);
    return 0;
}

/*
 * Detector 2: io_uring usage, auditd rule coverage, and kernel log indicators (T10, T12, T13)
 */
static void check_audit_rules(const eph_ctx_t *ctx, eph_report_t *report) {
    char rules_dir[512];
    snprintf(rules_dir, sizeof(rules_dir), "%s/audit/rules.d", ctx->etc_root);

    bool has_kill = false, has_module = false, has_bpf = false, has_iouring = false;
    bool any_readable = false;

    eph_strset_t files;
    eph_strset_init(&files);
    if (eph_raw_list_dir(rules_dir, &files) == 0) {
        for (size_t i = 0; i < files.count; i++) {
            char full[640];
            snprintf(full, sizeof(full), "%s/%s", rules_dir, files.items[i]);
            char *buf = NULL;
            if (eph_raw_read_file(full, &buf, NULL) == 0 && buf) {
                any_readable = true;
                if (strstr(buf, "kill")) has_kill = true;
                if (strstr(buf, "init_module") || strstr(buf, "finit_module")) has_module = true;
                if (strstr(buf, "-S bpf") || strstr(buf, ",bpf")) has_bpf = true;
                if (strstr(buf, "io_uring")) has_iouring = true;
                free(buf);
            }
        }
    }
    eph_strset_free(&files);

    if (!any_readable) {
        if (ctx->verbose) {
            eph_report_add_finding(
                report,
                "bh_audit_iouring_dmesg",
                EPH_ENGINE_BEHAVIORAL,
                "T12",
                EPH_SEV_INFO,
                "No readable auditd rules found under /etc/audit/rules.d",
                rules_dir,
                "Configure auditd rules for init_module/finit_module, kill, bpf, io_uring_*, and rmdir.");
        }
        return;
    }

    if (ctx->verbose && (!has_kill || !has_module || !has_bpf || !has_iouring)) {
        char detail[512];
        eph_fmt(detail, sizeof(detail),
                "Missing recommended rootkit auditd rules:%s%s%s%s.",
                has_module  ? "" : " init_module/finit_module",
                has_kill    ? "" : " kill",
                has_bpf     ? "" : " bpf",
                has_iouring ? "" : " io_uring");
        eph_report_add_finding(
            report,
            "bh_audit_iouring_dmesg",
            EPH_ENGINE_BEHAVIORAL,
            "T12",
            EPH_SEV_LOW,
            "Incomplete auditd rule coverage for rootkit telemetry",
            rules_dir,
            detail);
    }
}

static size_t check_iouring_fds(const eph_ctx_t *ctx,
                                eph_report_t *report,
                                size_t *unreadable_out) {
    eph_strset_t proc_entries;
    eph_strset_init(&proc_entries);
    if (eph_raw_list_dir(ctx->proc_root, &proc_entries) < 0) {
        eph_strset_free(&proc_entries);
        return 0;
    }

    size_t rings_found = 0;
    size_t unreadable = 0;

    for (size_t i = 0; i < proc_entries.count; i++) {
        const char *pid_str = proc_entries.items[i];
        if (!eph_is_numeric(pid_str)) continue;

        char fd_dir[512];
        snprintf(fd_dir, sizeof(fd_dir), "%s/%s/fd", ctx->proc_root, pid_str);

        eph_strset_t fds;
        eph_strset_init(&fds);
        if (eph_raw_list_dir(fd_dir, &fds) < 0) {
            unreadable++;
            eph_strset_free(&fds);
            continue;
        }

        size_t proc_rings = 0;
        for (size_t j = 0; j < fds.count; j++) {
            char link_path[640];
            char target[256];
            snprintf(link_path, sizeof(link_path), "%s/%s", fd_dir, fds.items[j]);
            ssize_t n = readlink(link_path, target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = '\0';
                if (strstr(target, "io_uring") != NULL) {
                    proc_rings++;
                }
            }
        }
        eph_strset_free(&fds);

        if (proc_rings > 0) {
            rings_found += proc_rings;
            if (ctx->verbose) {
                char comm_path[512];
                char *comm = NULL;
                snprintf(comm_path, sizeof(comm_path), "%s/%s/comm", ctx->proc_root, pid_str);
                (void)eph_raw_read_file(comm_path, &comm, NULL);
                if (comm) {
                    char *nl = strchr(comm, '\n');
                    if (nl) *nl = '\0';
                }
                char artifact[512];
                char detail[512];
                eph_fmt(artifact, sizeof(artifact), "pid=%s comm=%s rings=%zu",
                        pid_str, comm ? comm : "<unknown>", proc_rings);
                eph_fmt(detail, sizeof(detail),
                        "Process holds %zu active anon_inode:[io_uring] file descriptor(s). "
                        "Verify against expected high-I/O workloads (T10 RingReaper/Curing).",
                        proc_rings);
                eph_report_add_finding(
                    report,
                    "bh_audit_iouring_dmesg",
                    EPH_ENGINE_BEHAVIORAL,
                    "T10",
                    EPH_SEV_INFO,
                    "Active io_uring file descriptor observed",
                    artifact,
                    detail);
                free(comm);
            }
        }
    }

    if (unreadable_out) *unreadable_out = unreadable;
    eph_strset_free(&proc_entries);
    return rings_found;
}

static bool check_kmsg_indicators(eph_report_t *report) {
    char *buf = NULL;
    size_t len = 0;
    if (eph_raw_read_file("/dev/kmsg", &buf, &len) < 0 || !buf) {
        return false;
    }

    char *saveptr = NULL;
    size_t hits = 0;
    for (char *line = strtok_r(buf, "\n", &saveptr);
         line != NULL && hits < 15;
         line = strtok_r(NULL, "\n", &saveptr)) {
        if (strstr(line, "bpf_probe_write_user")) {
            hits++;
            eph_report_add_finding(
                report,
                "bh_audit_iouring_dmesg",
                EPH_ENGINE_BEHAVIORAL,
                "T8",
                EPH_SEV_HIGH,
                "Kernel log reports bpf_probe_write_user helper usage",
                "/dev/kmsg",
                "eBPF helper bpf_probe_write_user modifies userspace memory and is used by "
                "TripleCross and Boopkit eBPF rootkits.");
        } else if (strcasestr(line, "diamorphine") || strcasestr(line, "khook") ||
                   strcasestr(line, "reptile") || strcasestr(line, "kovid")) {
            hits++;
            eph_report_add_finding(
                report,
                "bh_audit_iouring_dmesg",
                EPH_ENGINE_BEHAVIORAL,
                "T1",
                EPH_SEV_CRITICAL,
                "Known rootkit string observed in kernel ring buffer",
                "/dev/kmsg",
                line);
        }
    }

    free(buf);
    return true;
}

static int run_audit_iouring_dmesg(const eph_ctx_t *ctx,
                                   eph_report_t *report,
                                   eph_detector_result_t *res) {
    check_audit_rules(ctx, report);
    size_t unreadable_fds = 0;
    size_t rings = check_iouring_fds(ctx, report, &unreadable_fds);
    bool kmsg_ok = check_kmsg_indicators(report);

    if (!kmsg_ok || unreadable_fds > 0) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note),
                "io_uring rings=%zu (%zu PIDs unreadable); /dev/kmsg %s",
                rings, unreadable_fds, kmsg_ok ? "scanned" : "unreadable (needs root)");
    } else {
        eph_fmt(res->status_note, sizeof(res->status_note),
                "scanned audit rules, /dev/kmsg, and process fds (%zu io_uring rings)",
                rings);
    }
    return 0;
}

/*
 * --- Zero-dependency native eBPF ELF loader & ringbuf poller (--watch mode) ---
 * Loads the embedded sensor.bpf.o directly via SYS_bpf + SYS_perf_event_open + mmap,
 * enabling a 100% static single-binary build with zero libbpf.so dependency.
 */

static volatile sig_atomic_t g_watch_stop = 0;
static uint64_t g_consumer_sequence;
static char g_sensor_boot_id[64];

static void handle_watch_sig(int sig) {
    (void)sig;
    g_watch_stop = 1;
}

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(SYS_bpf, cmd, attr, size);
}

static void handle_bpf_event(const eph_ctx_t *ctx, const struct eph_bpf_event *e) {
    const char *tech = "T12";
    const char *sev  = "MEDIUM";
    const char *kind = "UNKNOWN";

    switch (e->type) {
    case EPH_EVT_KILL_SIGNAL:
        kind = "KILL_SIGNAL";
        tech = (e->arg1 == 64 || (e->arg1 == 18 && e->arg0 == 666)) ? "T13" : "T12";
        sev  = (e->arg1 == 31 || e->arg1 == 63 || e->arg1 == 64 ||
                (e->arg1 == 18 && e->arg0 == 666)) ? "HIGH" : "LOW";
        break;
    case EPH_EVT_MODULE_LOAD:
        kind = "MODULE_LOAD";
        tech = "T1";
        sev  = "HIGH";
        break;
    case EPH_EVT_BPF_SYSCALL:
        kind = "BPF_SYSCALL";
        tech = "T8";
        sev  = "MEDIUM";
        break;
    case EPH_EVT_IO_URING_BULK:
        kind = "IO_URING_BULK";
        tech = "T10";
        sev  = "MEDIUM";
        break;
    default:
        break;
    }

    if (ctx->json_output) {
        printf("{\"ts_ns\": %llu, \"severity\": \"%s\", \"technique\": \"%s\", "
               "\"event\": \"%s\", \"pid\": %u, \"uid\": %u, \"comm\": ",
               (unsigned long long)e->ts_ns, sev, tech, kind, e->tgid, e->uid);
        eph_json_string(e->comm, sizeof(e->comm));
        printf(", \"arg0\": %d, \"arg1\": %d, \"phase\": \"attempt\", \"consumer_seq\": %llu, \"sequence_source\": \"consumer\", \"boot_id\": ", e->arg0, e->arg1, (unsigned long long)++g_consumer_sequence);
        eph_json_string(g_sensor_boot_id, sizeof(g_sensor_boot_id));
        printf("}\n");
    } else {
        printf("[%s] (%s) %-14s pid=%-6u uid=%-5u comm=%-16.16s arg0=%d arg1=%d\n",
               sev, tech, kind, e->tgid, e->uid, e->comm, e->arg0, e->arg1);
    }
    fflush(stdout);
}

static void emit_watch_heartbeat(const eph_ctx_t *ctx, uint64_t ns, size_t attached, size_t cpu_attachments) {
    uint64_t sequence = ++g_consumer_sequence;
    if (ctx->json_output) {
        printf("{\"event\": \"SENSOR_HEARTBEAT\", \"consumer_seq\": %llu, \"sequence_source\": \"consumer\", \"ts_monotonic_ns\": %llu, \"attached\": %zu, \"cpu_attachments\": %zu, \"boot_id\": ",
               (unsigned long long)sequence, (unsigned long long)ns, attached, cpu_attachments);
        eph_json_string(g_sensor_boot_id, sizeof(g_sensor_boot_id));
        printf("}\n");
    } else {
        printf("[INFO] (T15) SENSOR_HEARTBEAT consumer_seq=%llu boot_id=%s attached=%zu cpu_attachments=%zu\n",
               (unsigned long long)sequence, g_sensor_boot_id, attached, cpu_attachments);
    }
    fflush(stdout);
}

static int read_tracepoint_id(const eph_ctx_t *ctx, const char *tp_subpath) {
    char p[2][512];
    snprintf(p[0], sizeof(p[0]), "%s/kernel/tracing/events/%s/id", ctx->sys_root, tp_subpath);
    snprintf(p[1], sizeof(p[1]), "%s/kernel/debug/tracing/events/%s/id", ctx->sys_root, tp_subpath);
    for (int i = 0; i < 2; i++) {
        char *buf = NULL;
        if (eph_raw_read_file(p[i], &buf, NULL) == 0 && buf) {
            int id = atoi(buf);
            free(buf);
            if (id > 0) return id;
        }
    }
    return -ENOENT;
}

static int attach_tracepoint_prog(const eph_ctx_t *ctx, const char *tp_subpath, int prog_fd, int cpu) {
    int tp_id = read_tracepoint_id(ctx, tp_subpath);
    if (tp_id < 0) return tp_id;

    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_TRACEPOINT;
    pe.size = sizeof(pe);
    pe.config = (uint64_t)tp_id;
    pe.sample_period = 1;
    pe.wakeup_events = 1;

    int pfd = (int)syscall(SYS_perf_event_open, &pe, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC);
    if (pfd < 0) return -errno;

    if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 ||
        ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
        int err = -errno;
        close(pfd);
        return err;
    }
    return pfd;
}

static int online_cpus(const eph_ctx_t *ctx, int **out) {
    char path[512], *text = NULL;
    eph_fmt(path, sizeof(path), "%s/devices/system/cpu/online", ctx->sys_root);
    int rc = eph_raw_read_file(path, &text, NULL);
    if (rc < 0) return rc;
    int *ids = malloc(65536 * sizeof(*ids));
    if (!ids) { free(text); return -ENOMEM; }
    char *p = text;
    size_t count = 0;
    while (*p && !isspace((unsigned char)*p)) {
        char *end;
        errno = 0;
        long first = strtol(p, &end, 10), last = first;
        if (errno || end == p || first < 0 || first > 65535) goto invalid;
        p = end;
        if (*p == '-') {
            p++;
            errno = 0;
            last = strtol(p, &end, 10);
            if (errno || end == p || last < first || last > 65535) goto invalid;
            p = end;
        }
        if (count && first <= ids[count - 1]) goto invalid;
        for (long cpu = first; cpu <= last; cpu++) ids[count++] = (int)cpu;
        if (*p == ',') { p++; if (!*p || isspace((unsigned char)*p)) goto invalid; }
        else if (*p && !isspace((unsigned char)*p)) goto invalid;
    }
    while (isspace((unsigned char)*p)) p++;
    if (*p || !count) goto invalid;
    free(text);
    *out = ids;
    return (int)count;
invalid:
    free(ids);
    free(text);
    return -EINVAL;
}

static int consume_events(const eph_ctx_t *ctx, unsigned long *cons_pos,
                          const unsigned long *prod_pos, const uint8_t *ring_data,
                          size_t ring_size) {
    unsigned long cons = __atomic_load_n(cons_pos, __ATOMIC_ACQUIRE);
    unsigned long prod = __atomic_load_n(prod_pos, __ATOMIC_ACQUIRE);
    if (prod - cons > ring_size) return -EIO;
    while (cons != prod) {
        const uint32_t *hdr = (const uint32_t *)(ring_data + (cons & (ring_size - 1)));
        uint32_t len = __atomic_load_n(hdr, __ATOMIC_ACQUIRE);
        if (len & BPF_RINGBUF_BUSY_BIT) break;
        uint32_t payload = len & ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
        uint64_t size = ((uint64_t)BPF_RINGBUF_HDR_SZ + payload + 7ULL) & ~7ULL;
        if (size > ring_size || size > prod - cons) return -EIO;
        if (!(len & BPF_RINGBUF_DISCARD_BIT)) {
            if (payload != sizeof(struct eph_bpf_event)) return -EIO;
            const struct eph_bpf_event *event = (const struct eph_bpf_event *)
                (ring_data + (cons & (ring_size - 1)) + BPF_RINGBUF_HDR_SZ);
            handle_bpf_event(ctx, event);
        }
        cons += (unsigned long)size;
        __atomic_store_n(cons_pos, cons, __ATOMIC_RELEASE);
    }
    return 0;
}

int eph_watch_bpf_sensor(const eph_ctx_t *ctx) {
    const uint8_t *elf = eph_sensor_bpf_start;
    size_t elf_sz = (size_t)(eph_sensor_bpf_end - eph_sensor_bpf_start);
    char *file_buf = NULL;

    if (ctx->bpf_obj_path[0] != '\0') {
        int rc = eph_raw_read_file(ctx->bpf_obj_path, &file_buf, &elf_sz);
        if (rc < 0 || !file_buf) {
            int error = rc < 0 ? rc : -EINVAL;
            fprintf(stderr, "Failed to read eBPF object '%s': %s\n",
                    ctx->bpf_obj_path, strerror(-error));
            return error;
        }
        elf = (const uint8_t *)file_buf;
    }

    if (elf_sz < sizeof(Elf64_Ehdr)) {
        free(file_buf);
        fprintf(stderr, "Invalid embedded eBPF ELF object.\n");
        return -EINVAL;
    }

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)elf;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64 || ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr->e_machine != EM_BPF || ehdr->e_shentsize != sizeof(Elf64_Shdr) ||
        ehdr->e_shoff > elf_sz || (ehdr->e_shoff & 7) ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > elf_sz - ehdr->e_shoff ||
        ehdr->e_shstrndx >= ehdr->e_shnum) {
        free(file_buf);
        fprintf(stderr, "Corrupt eBPF ELF headers.\n");
        return -EINVAL;
    }

    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(elf + ehdr->e_shoff);
    for (size_t i = 0; i < ehdr->e_shnum; i++) {
        if (shdrs[i].sh_type != SHT_NOBITS && (shdrs[i].sh_offset > elf_sz ||
            shdrs[i].sh_size > elf_sz - shdrs[i].sh_offset)) { free(file_buf); return -EINVAL; }
        if ((shdrs[i].sh_offset & 7) && (shdrs[i].sh_type == SHT_SYMTAB || shdrs[i].sh_type == SHT_REL)) { free(file_buf); return -EINVAL; }
    }
    const Elf64_Shdr *shstr_sh = &shdrs[ehdr->e_shstrndx];
    if (shstr_sh->sh_type != SHT_STRTAB) { free(file_buf); return -EINVAL; }
    const char *shstrtab = (const char *)(elf + shstr_sh->sh_offset);

    /* Locate symtab + strtab for verifying map relocations */
    const Elf64_Sym *symtab = NULL;
    size_t sym_count = 0;
    const char *strtab = NULL;
    size_t strtab_sz = 0;
    for (uint16_t i = 0; i < ehdr->e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB && shdrs[i].sh_link < ehdr->e_shnum) {
            if (shdrs[i].sh_entsize != sizeof(Elf64_Sym) || shdrs[i].sh_size % sizeof(Elf64_Sym)) { free(file_buf); return -EINVAL; }
            if (shdrs[shdrs[i].sh_link].sh_type != SHT_STRTAB) { free(file_buf); return -EINVAL; }
            symtab = (const Elf64_Sym *)(elf + shdrs[i].sh_offset);
            sym_count = shdrs[i].sh_size / sizeof(Elf64_Sym);
            strtab = (const char *)(elf + shdrs[shdrs[i].sh_link].sh_offset);
            strtab_sz = shdrs[shdrs[i].sh_link].sh_size;
            break;
        }
    }

    int *cpu_ids = NULL;
    int cpus = online_cpus(ctx, &cpu_ids);
    if (cpus < 0) { free(file_buf); return cpus; }
    int *perf_fds = calloc((size_t)cpus * 16, sizeof(*perf_fds));
    if (!perf_fds) { free(file_buf); free(cpu_ids); return -ENOMEM; }
    size_t perf_count = 0;
    bool incomplete = false;
    size_t expected = 0;

    /* 1. Create the 256 KiB BPF ringbuf map */
    const size_t ring_size = 256u * 1024u;
    union bpf_attr map_attr;
    memset(&map_attr, 0, sizeof(map_attr));
    map_attr.map_type = BPF_MAP_TYPE_RINGBUF;
    map_attr.max_entries = (uint32_t)ring_size;
    snprintf(map_attr.map_name, sizeof(map_attr.map_name), "eph_events");

    int map_fd = sys_bpf(BPF_MAP_CREATE, &map_attr, sizeof(map_attr));
    if (map_fd < 0) {
        int err = -errno;
        free(file_buf);
        free(perf_fds);
        free(cpu_ids);
        fprintf(stderr, "Failed to create BPF ringbuf map (need root/CAP_BPF): %s\n",
                strerror(errno));
        return err;
    }

    union bpf_attr loss_attr;
    memset(&loss_attr, 0, sizeof(loss_attr));
    loss_attr.map_type = BPF_MAP_TYPE_ARRAY;
    loss_attr.key_size = sizeof(uint32_t);
    loss_attr.value_size = sizeof(uint64_t);
    loss_attr.max_entries = 1;
    int loss_fd = sys_bpf(BPF_MAP_CREATE, &loss_attr, sizeof(loss_attr));
    if (loss_fd < 0) {
        int error = errno;
        free(file_buf);
        free(perf_fds);
        free(cpu_ids);
        close(map_fd);
        return -error;
    }

    /* 2. Load and attach every SEC("tp/...") tracepoint program from the embedded ELF */
    int prog_fds[16];

    size_t attached = 0;

    for (uint16_t i = 0; i < ehdr->e_shnum; i++) {
        if (shdrs[i].sh_type != SHT_PROGBITS || !(shdrs[i].sh_flags & SHF_EXECINSTR)) continue;
        if (shdrs[i].sh_name >= shstr_sh->sh_size) { incomplete = true; continue; }
        const char *sec_name = shstrtab + shdrs[i].sh_name;
        if (!memchr(sec_name, 0, shstr_sh->sh_size - shdrs[i].sh_name)) { incomplete = true; continue; }
        if (strncmp(sec_name, "tp/", 3) != 0) continue;

        expected++;
        if (attached == 16) { incomplete = true; continue; }
        size_t code_sz = shdrs[i].sh_size;
        if (code_sz == 0 || (code_sz % sizeof(struct bpf_insn)) != 0 ||
            shdrs[i].sh_offset + code_sz > elf_sz) {
            incomplete = true;
            continue;
        }

        struct bpf_insn *insns = malloc(code_sz);
        if (!insns) { incomplete = true; continue; }
        memcpy(insns, elf + shdrs[i].sh_offset, code_sz);
        size_t insn_cnt = code_sz / sizeof(struct bpf_insn);

        /* Apply SHT_REL map FD relocations targeting this program section */
        for (uint16_t r = 0; r < ehdr->e_shnum; r++) {
            if (shdrs[r].sh_type != SHT_REL || shdrs[r].sh_info != i) continue;
            if (shdrs[r].sh_entsize != sizeof(Elf64_Rel) || shdrs[r].sh_size % sizeof(Elf64_Rel)) { incomplete = true; continue; }
            const Elf64_Rel *rels = (const Elf64_Rel *)(elf + shdrs[r].sh_offset);
            size_t rel_cnt = shdrs[r].sh_size / sizeof(Elf64_Rel);
            for (size_t k = 0; k < rel_cnt; k++) {
                size_t insn_idx = rels[k].r_offset / sizeof(struct bpf_insn);
                uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rels[k].r_info);
                if (ELF64_R_TYPE(rels[k].r_info) != R_BPF_64_64 || insn_idx + 1 >= insn_cnt || rels[k].r_offset % sizeof(struct bpf_insn)) { incomplete = true; continue; }
                if (insns[insn_idx].code == (BPF_LD | BPF_DW | BPF_IMM)) {
                    const char *sname = (symtab && strtab && sym_idx < sym_count &&
                                         symtab[sym_idx].st_name < strtab_sz)
                                        ? (strtab + symtab[sym_idx].st_name) : "";
                    if (sname[0] && memchr(sname, 0, strtab_sz - (size_t)(sname - strtab)) && (strcmp(sname, "eph_events") == 0 || strcmp(sname, "eph_lost") == 0)) {
                        insns[insn_idx].src_reg = BPF_PSEUDO_MAP_FD;
                        insns[insn_idx].imm = strcmp(sname, "eph_lost") == 0 ? loss_fd : map_fd;
                    } else { incomplete = true; }
                } else { incomplete = true; }
            }
        }

        char verifier_log[4096];
        memset(verifier_log, 0, sizeof(verifier_log));

        union bpf_attr pattr;
        memset(&pattr, 0, sizeof(pattr));
        pattr.prog_type = BPF_PROG_TYPE_TRACEPOINT;
        pattr.insn_cnt  = (uint32_t)insn_cnt;
        pattr.insns     = (uint64_t)(uintptr_t)insns;
        pattr.license   = (uint64_t)(uintptr_t)"Dual BSD/GPL";
        if (ctx->debug) {
            pattr.log_level = 1;
            pattr.log_size  = sizeof(verifier_log);
            pattr.log_buf   = (uint64_t)(uintptr_t)verifier_log;
        }

        int pfd = sys_bpf(BPF_PROG_LOAD, &pattr, sizeof(pattr));
        free(insns);
        if (pfd < 0) {
            fprintf(stderr, "Warning: failed to load BPF section '%s': %s\n",
                    sec_name, strerror(errno));
            incomplete = true;
            if (ctx->debug && verifier_log[0]) {
                fprintf(stderr, "%s\n", verifier_log);
            }
            continue;
        }

        size_t before = perf_count;
        for (int index = 0; index < cpus; index++) {
            int cpu = cpu_ids[index];
            int efd = attach_tracepoint_prog(ctx, sec_name + 3, pfd, cpu);
            if (efd < 0) {
                fprintf(stderr, "Cannot attach %s on CPU %d: %s\n", sec_name + 3, cpu, strerror(-efd));
                incomplete = true;
                continue;
            }
            perf_fds[perf_count++] = efd;
        }
        if (perf_count == before) { close(pfd); incomplete = true; continue; }
        prog_fds[attached] = pfd;
        attached++;
    }

    free(file_buf);

    if (attached == 0 || attached != expected || incomplete) {
        fprintf(stderr, "eBPF attachment incomplete (%zu/%zu tracepoints).\n", attached, expected);
        for (size_t i = 0; i < perf_count; i++) close(perf_fds[i]);
        for (size_t i = 0; i < attached; i++) close(prog_fds[i]);
        free(perf_fds);
        free(cpu_ids);
        close(map_fd);
        close(loss_fd);
        return -EIO;
    }

    /* 3. mmap consumer/producer pages + double-mapped ring data */
    long page_sz_l = sysconf(_SC_PAGESIZE);
    size_t page_sz = page_sz_l > 0 ? (size_t)page_sz_l : 4096u;

    void *cons_map = mmap(NULL, page_sz, PROT_READ | PROT_WRITE, MAP_SHARED, map_fd, 0);
    size_t prod_map_sz = page_sz + 2u * ring_size;
    void *prod_map = mmap(NULL, prod_map_sz, PROT_READ, MAP_SHARED, map_fd, (off_t)page_sz);
    if (cons_map == MAP_FAILED || prod_map == MAP_FAILED) {
        int error = errno;
        fprintf(stderr, "Failed to mmap BPF ringbuf: %s\n", strerror(error));
        if (cons_map != MAP_FAILED) munmap(cons_map, page_sz);
        if (prod_map != MAP_FAILED) munmap(prod_map, prod_map_sz);
        for (size_t i = 0; i < perf_count; i++) close(perf_fds[i]);
        for (size_t i = 0; i < attached; i++) close(prog_fds[i]);
        free(perf_fds);
        free(cpu_ids);
        close(map_fd);
        close(loss_fd);
        return -error;
    }

    unsigned long *cons_pos = (unsigned long *)cons_map;
    const unsigned long *prod_pos = (const unsigned long *)prod_map;
    const uint8_t *ring_data = (const uint8_t *)prod_map + page_sz;

    g_watch_stop = 0;
    g_consumer_sequence = 0;
    g_sensor_boot_id[0] = 0;
    char boot_path[512], *boot = NULL;
    eph_fmt(boot_path, sizeof(boot_path), "%s/sys/kernel/random/boot_id", ctx->proc_root);
    if (eph_raw_read_file(boot_path, &boot, NULL) == 0 && boot) {
        char *newline = strchr(boot, '\n');
        if (newline) *newline = 0;
        eph_fmt(g_sensor_boot_id, sizeof(g_sensor_boot_id), "%s", boot);
        free(boot);
    }
    signal(SIGINT, handle_watch_sig);
    signal(SIGTERM, handle_watch_sig);

    fprintf(stderr, "Ephedrine native eBPF sensor attached (%zu tracepoints, zero libbpf). Monitoring%s...\n",
            attached,
            ctx->watch_seconds > 0 ? " (timed)" : " (Ctrl-C to stop)");

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int result = 0;
    int64_t last_heartbeat_ns = 0;
    while (!g_watch_stop) {
        struct pollfd pfd = { .fd = map_fd, .events = POLLIN };
        int prc = poll(&pfd, 1, 250);
        if (prc < 0 && errno != EINTR) {
            fprintf(stderr, "poll error: %s\n", strerror(errno));
            result = -errno;
            break;
        }

        if (consume_events(ctx, cons_pos, prod_pos, ring_data, ring_size) < 0) { result = -EIO; break; }

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t elapsed_ns = (int64_t)(now.tv_sec - start.tv_sec) * 1000000000LL + now.tv_nsec - start.tv_nsec;
        if (elapsed_ns - last_heartbeat_ns >= 1000000000LL) {
            emit_watch_heartbeat(ctx, (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec, attached, perf_count);
            last_heartbeat_ns = elapsed_ns;
        }
        if (ctx->watch_seconds > 0 && elapsed_ns >= (int64_t)ctx->watch_seconds * 1000000000LL) {
            break;
        }
    }

    for (size_t i = 0; i < perf_count; i++) close(perf_fds[i]);
    if (consume_events(ctx, cons_pos, prod_pos, ring_data, ring_size) < 0) result = -EIO;
    uint64_t pending = __atomic_load_n(prod_pos, __ATOMIC_ACQUIRE) - __atomic_load_n(cons_pos, __ATOMIC_ACQUIRE);
    int *final_ids = NULL;
    int final_count = online_cpus(ctx, &final_ids);
    if (final_count != cpus || (final_count > 0 && memcmp(cpu_ids, final_ids, (size_t)cpus * sizeof(*cpu_ids)))) result = -EAGAIN;
    free(final_ids);
    uint32_t key = 0;
    uint64_t lost = 0;
    union bpf_attr lookup;
    memset(&lookup, 0, sizeof(lookup));
    lookup.map_fd = (uint32_t)loss_fd;
    lookup.key = (uint64_t)(uintptr_t)&key;
    lookup.value = (uint64_t)(uintptr_t)&lost;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &lookup, sizeof(lookup)) < 0) result = -errno;
    if (lost || pending) result = -ENOBUFS;
    if (ctx->json_output) {
        printf("{\"event\": \"SENSOR_SUMMARY\", \"complete\": %s, \"lost_events\": %llu, \"pending_bytes\": %llu, \"attached\": %zu, \"expected\": %zu, \"cpu_attachments\": %zu, \"consumer_seq\": %llu, \"sequence_source\": \"consumer\"}\n",
               result ? "false" : "true", (unsigned long long)lost, (unsigned long long)pending,
               attached, expected, perf_count, (unsigned long long)++g_consumer_sequence);
    } else {
        fprintf(stderr, "Sensor complete=%s lost=%llu pending_bytes=%llu\n", result ? "no" : "yes", (unsigned long long)lost, (unsigned long long)pending);
    }
    munmap(prod_map, prod_map_sz);
    munmap(cons_map, page_sz);
    for (size_t i = 0; i < attached; i++) close(prog_fds[i]);
    free(perf_fds);
    free(cpu_ids);
    close(map_fd);
    close(loss_fd);
    return result;
}

static const eph_detector_t g_behavioral_detectors[] = {
    {
        .id = "bh_kthread_lineage",
        .name = "Kernel Thread Lineage Check",
        .description = "Detects userland processes spawned under kthreadd (PID 2)",
        .engine = EPH_ENGINE_BEHAVIORAL,
        .techniques = "T5,T6,T12",
        .needs_root = false,
        .run = run_kthread_lineage,
    },
    {
        .id = "bh_audit_iouring_dmesg",
        .name = "Auditd, io_uring & Kernel Log Check",
        .description = "Checks active io_uring fds, auditd rule coverage, and /dev/kmsg indicators",
        .engine = EPH_ENGINE_BEHAVIORAL,
        .techniques = "T8,T10,T12,T13",
        .needs_root = true,
        .run = run_audit_iouring_dmesg,
    },
};

const eph_detector_t *eph_behavioral_detectors(size_t *count) {
    if (count) *count = sizeof(g_behavioral_detectors) / sizeof(g_behavioral_detectors[0]);
    return g_behavioral_detectors;
}
