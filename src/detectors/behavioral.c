#define _GNU_SOURCE
#include "ephedrine.h"
#include "eph_events.h"

#include <elf.h>
#include <errno.h>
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

    size_t checked = 0;
    for (size_t i = 0; i < proc_entries.count; i++) {
        const char *pid_str = proc_entries.items[i];
        if (!eph_is_numeric(pid_str)) continue;
        checked++;

        char status_path[512];
        snprintf(status_path, sizeof(status_path), "%s/%s/status", ctx->proc_root, pid_str);
        char *sbuf = NULL;
        if (eph_raw_read_file(status_path, &sbuf, NULL) < 0 || !sbuf) continue;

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

    eph_fmt(res->status_note, sizeof(res->status_note),
            "inspected lineage for %zu processes", checked);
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

    if (!kmsg_ok || (!ctx->is_root && unreadable_fds > 0)) {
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
               "\"event\": \"%s\", \"pid\": %u, \"uid\": %u, \"comm\": \"%s\", "
               "\"arg0\": %d, \"arg1\": %d}\n",
               (unsigned long long)e->ts_ns, sev, tech, kind,
               e->tgid, e->uid, e->comm, e->arg0, e->arg1);
    } else {
        printf("[%s] (%s) %-14s pid=%-6u uid=%-5u comm=%-16s arg0=%d arg1=%d\n",
               sev, tech, kind, e->tgid, e->uid, e->comm, e->arg0, e->arg1);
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

static int attach_tracepoint_prog(const eph_ctx_t *ctx, const char *tp_subpath, int prog_fd) {
    int tp_id = read_tracepoint_id(ctx, tp_subpath);
    if (tp_id < 0) return tp_id;

    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_TRACEPOINT;
    pe.size = sizeof(pe);
    pe.config = (uint64_t)tp_id;
    pe.sample_period = 1;
    pe.wakeup_events = 1;

    int pfd = (int)syscall(SYS_perf_event_open, &pe, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
    if (pfd < 0) return -errno;

    if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 ||
        ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
        int err = -errno;
        close(pfd);
        return err;
    }
    return pfd;
}

int eph_watch_bpf_sensor(const eph_ctx_t *ctx) {
    const uint8_t *elf = eph_sensor_bpf_start;
    size_t elf_sz = (size_t)(eph_sensor_bpf_end - eph_sensor_bpf_start);
    char *file_buf = NULL;

    if (ctx->bpf_obj_path[0] != '\0') {
        if (eph_raw_read_file(ctx->bpf_obj_path, &file_buf, &elf_sz) < 0 || !file_buf) {
            fprintf(stderr, "Failed to read eBPF object '%s': %s\n",
                    ctx->bpf_obj_path, strerror(errno));
            return -errno;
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
        ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_shoff + (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > elf_sz ||
        ehdr->e_shstrndx >= ehdr->e_shnum) {
        free(file_buf);
        fprintf(stderr, "Corrupt eBPF ELF headers.\n");
        return -EINVAL;
    }

    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(elf + ehdr->e_shoff);
    const Elf64_Shdr *shstr_sh = &shdrs[ehdr->e_shstrndx];
    const char *shstrtab = (const char *)(elf + shstr_sh->sh_offset);

    /* Locate symtab + strtab for verifying map relocations */
    const Elf64_Sym *symtab = NULL;
    size_t sym_count = 0;
    const char *strtab = NULL;
    size_t strtab_sz = 0;
    for (uint16_t i = 0; i < ehdr->e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB && shdrs[i].sh_link < ehdr->e_shnum) {
            symtab = (const Elf64_Sym *)(elf + shdrs[i].sh_offset);
            sym_count = shdrs[i].sh_size / sizeof(Elf64_Sym);
            strtab = (const char *)(elf + shdrs[shdrs[i].sh_link].sh_offset);
            strtab_sz = shdrs[shdrs[i].sh_link].sh_size;
            break;
        }
    }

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
        fprintf(stderr, "Failed to create BPF ringbuf map (need root/CAP_BPF): %s\n",
                strerror(errno));
        return err;
    }

    /* 2. Load and attach every SEC("tp/...") tracepoint program from the embedded ELF */
    int prog_fds[16];
    int perf_fds[16];
    size_t attached = 0;

    for (uint16_t i = 0; i < ehdr->e_shnum && attached < 16; i++) {
        if (shdrs[i].sh_type != SHT_PROGBITS || !(shdrs[i].sh_flags & SHF_EXECINSTR)) continue;
        if (shdrs[i].sh_name >= shstr_sh->sh_size) continue;
        const char *sec_name = shstrtab + shdrs[i].sh_name;
        if (strncmp(sec_name, "tp/", 3) != 0) continue;

        size_t code_sz = shdrs[i].sh_size;
        if (code_sz == 0 || (code_sz % sizeof(struct bpf_insn)) != 0 ||
            shdrs[i].sh_offset + code_sz > elf_sz) {
            continue;
        }

        struct bpf_insn *insns = malloc(code_sz);
        if (!insns) continue;
        memcpy(insns, elf + shdrs[i].sh_offset, code_sz);
        size_t insn_cnt = code_sz / sizeof(struct bpf_insn);

        /* Apply SHT_REL map FD relocations targeting this program section */
        for (uint16_t r = 0; r < ehdr->e_shnum; r++) {
            if (shdrs[r].sh_type != SHT_REL || shdrs[r].sh_info != i) continue;
            const Elf64_Rel *rels = (const Elf64_Rel *)(elf + shdrs[r].sh_offset);
            size_t rel_cnt = shdrs[r].sh_size / sizeof(Elf64_Rel);
            for (size_t k = 0; k < rel_cnt; k++) {
                size_t insn_idx = rels[k].r_offset / sizeof(struct bpf_insn);
                uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rels[k].r_info);
                if (insn_idx >= insn_cnt) continue;
                if (insns[insn_idx].code == (BPF_LD | BPF_DW | BPF_IMM)) {
                    const char *sname = (symtab && strtab && sym_idx < sym_count &&
                                         symtab[sym_idx].st_name < strtab_sz)
                                        ? (strtab + symtab[sym_idx].st_name) : "";
                    if (sname[0] == '\0' || strcmp(sname, "eph_events") == 0) {
                        insns[insn_idx].src_reg = BPF_PSEUDO_MAP_FD;
                        insns[insn_idx].imm = map_fd;
                    }
                }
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
            if (ctx->debug && verifier_log[0]) {
                fprintf(stderr, "%s\n", verifier_log);
            }
            continue;
        }

        int efd = attach_tracepoint_prog(ctx, sec_name + 3, pfd);
        if (efd < 0) {
            fprintf(stderr, "Warning: failed to attach tracepoint '%s': %s\n",
                    sec_name + 3, strerror(-efd));
            close(pfd);
            continue;
        }

        prog_fds[attached] = pfd;
        perf_fds[attached] = efd;
        attached++;
    }

    free(file_buf);

    if (attached == 0) {
        fprintf(stderr, "No eBPF tracepoints could be attached.\n");
        close(map_fd);
        return -EIO;
    }

    /* 3. mmap consumer/producer pages + double-mapped ring data */
    long page_sz_l = sysconf(_SC_PAGESIZE);
    size_t page_sz = page_sz_l > 0 ? (size_t)page_sz_l : 4096u;

    void *cons_map = mmap(NULL, page_sz, PROT_READ | PROT_WRITE, MAP_SHARED, map_fd, 0);
    size_t prod_map_sz = page_sz + 2u * ring_size;
    void *prod_map = mmap(NULL, prod_map_sz, PROT_READ, MAP_SHARED, map_fd, (off_t)page_sz);
    if (cons_map == MAP_FAILED || prod_map == MAP_FAILED) {
        fprintf(stderr, "Failed to mmap BPF ringbuf: %s\n", strerror(errno));
        if (cons_map != MAP_FAILED) munmap(cons_map, page_sz);
        if (prod_map != MAP_FAILED) munmap(prod_map, prod_map_sz);
        for (size_t i = 0; i < attached; i++) {
            close(perf_fds[i]);
            close(prog_fds[i]);
        }
        close(map_fd);
        return -errno;
    }

    unsigned long *cons_pos = (unsigned long *)cons_map;
    const unsigned long *prod_pos = (const unsigned long *)prod_map;
    const uint8_t *ring_data = (const uint8_t *)prod_map + page_sz;
    const uint64_t mask = ring_size - 1;

    g_watch_stop = 0;
    signal(SIGINT, handle_watch_sig);
    signal(SIGTERM, handle_watch_sig);

    fprintf(stderr, "Ephedrine native eBPF sensor attached (%zu tracepoints, zero libbpf). Monitoring%s...\n",
            attached,
            ctx->watch_seconds > 0 ? " (timed)" : " (Ctrl-C to stop)");

    time_t start = time(NULL);
    while (!g_watch_stop) {
        struct pollfd pfd = { .fd = map_fd, .events = POLLIN };
        int prc = poll(&pfd, 1, 250);
        if (prc < 0 && errno != EINTR) {
            fprintf(stderr, "poll error: %s\n", strerror(errno));
            break;
        }

        unsigned long cons = *cons_pos;
        unsigned long prod = __atomic_load_n(prod_pos, __ATOMIC_ACQUIRE);
        while (cons < prod) {
            const uint32_t *hdr = (const uint32_t *)(ring_data + (cons & mask));
            uint32_t len = __atomic_load_n(hdr, __ATOMIC_ACQUIRE);
            if (len & BPF_RINGBUF_BUSY_BIT) {
                break;
            }
            uint32_t payload_len = len & ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
            if (!(len & BPF_RINGBUF_DISCARD_BIT) && payload_len >= sizeof(struct eph_bpf_event)) {
                const struct eph_bpf_event *ev =
                    (const struct eph_bpf_event *)(ring_data + (cons & mask) + BPF_RINGBUF_HDR_SZ);
                handle_bpf_event(ctx, ev);
            }
            uint64_t rec_sz = ((uint64_t)BPF_RINGBUF_HDR_SZ + payload_len + 7ULL) & ~7ULL;
            cons += (unsigned long)rec_sz;
            __atomic_store_n(cons_pos, cons, __ATOMIC_RELEASE);
        }

        if (ctx->watch_seconds > 0 && (time(NULL) - start) >= ctx->watch_seconds) {
            break;
        }
    }

    munmap(prod_map, prod_map_sz);
    munmap(cons_map, page_sz);
    for (size_t i = 0; i < attached; i++) {
        close(perf_fds[i]);
        close(prog_fds[i]);
    }
    close(map_fd);
    return 0;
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
