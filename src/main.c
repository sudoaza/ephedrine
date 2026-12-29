#include "ephedrine.h"

#include <getopt.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n"
           "Ephedrine (%s) — self-contained Linux rootkit detection binary\n\n"
           "Options:\n"
           "  -e, --engine <name>      Run only one engine (cross_view, kernel_integrity,\n"
           "                           persistence, behavioral, out_of_band)\n"
           "  -d, --detector <id>      Run only one detector by ID\n"
           "  -j, --json               Emit report as JSON\n"
           "  -v, --verbose            Include informational posture findings\n"
           "      --debug              Emit debug diagnostics to stderr\n"
           "      --memdump <path>     Analyze offline ELF64 (vmcore/QEMU) or LiME dump\n"
           "                           instead of live /proc/kcore (no Volatility required)\n"
           "      --kallsyms <path>    Use saved kallsyms file (for offline --memdump analysis)\n"
           "      --vmlinux <path>     Compare live/dump kernel text against unstripped vmlinux ELF\n"
           "      --btf <path>         Matching raw BTF for kernel operations layouts\n"
           "      --bpf-obj <path>     Override embedded eBPF sensor object path\n"
           "      --watch <seconds>    Attach embedded eBPF behavioral sensor and monitor events\n"
           "                           (requires CAP_BPF/CAP_SYS_ADMIN; 0 = until Ctrl-C)\n"
           "      --list-detectors     List registered detectors and exit\n"
           "      --list-techniques    List built-in T1-T13 technique taxonomy and exit\n"
           "  -h, --help               Show this help\n\n"
           "Exit codes:\n"
           "  0  Completed scan without HIGH or CRITICAL findings\n"
           "  1  CLI error or incomplete scan\n"
           "  2  Completed scan with HIGH or CRITICAL findings\n"
           "  3  HIGH or CRITICAL findings and incomplete scan\n",
           prog, EPHEDRINE_VERSION);
}

int main(int argc, char **argv) {
    eph_ctx_t ctx;
    eph_ctx_defaults(&ctx);

    bool list_detectors = false;
    bool list_techniques = false;
    bool watch_mode = false;

    static const struct option long_opts[] = {
        {"engine",          required_argument, NULL, 'e'},
        {"detector",        required_argument, NULL, 'd'},
        {"json",            no_argument,       NULL, 'j'},
        {"verbose",         no_argument,       NULL, 'v'},
        {"debug",           no_argument,       NULL, 1001},
        {"memdump",         required_argument, NULL, 1002},
        {"kallsyms",        required_argument, NULL, 1003},
        {"vmlinux",         required_argument, NULL, 1004},
        {"btf",             required_argument, NULL, 1009},
        {"bpf-obj",         required_argument, NULL, 1005},
        {"watch",           required_argument, NULL, 1006},
        {"list-detectors",  no_argument,       NULL, 1007},
        {"list-techniques", no_argument,       NULL, 1008},
        {"help",            no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "e:d:jvh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'e': {
            int eng = eph_engine_from_name(optarg);
            if (eng < 0) {
                fprintf(stderr, "Unknown engine: %s\n", optarg);
                return 1;
            }
            ctx.engine_filter = eng;
            break;
        }
        case 'd':
            if (strlen(optarg) >= sizeof(ctx.detector_filter)) return 1;
            eph_fmt(ctx.detector_filter, sizeof(ctx.detector_filter), "%s", optarg);
            break;
        case 'j':
            ctx.json_output = true;
            break;
        case 'v':
            ctx.verbose = true;
            break;
        case 1001:
            ctx.debug = true;
            break;
        case 1002:
            if (strlen(optarg) >= sizeof(ctx.memdump_path)) return 1;
            eph_fmt(ctx.memdump_path, sizeof(ctx.memdump_path), "%s", optarg);
            break;
        case 1003:
            if (strlen(optarg) >= sizeof(ctx.kallsyms_path)) return 1;
            eph_fmt(ctx.kallsyms_path, sizeof(ctx.kallsyms_path), "%s", optarg);
            break;
        case 1004:
            if (strlen(optarg) >= sizeof(ctx.vmlinux_path)) return 1;
            eph_fmt(ctx.vmlinux_path, sizeof(ctx.vmlinux_path), "%s", optarg);
            break;
        case 1005:
            if (strlen(optarg) >= sizeof(ctx.bpf_obj_path)) return 1;
            eph_fmt(ctx.bpf_obj_path, sizeof(ctx.bpf_obj_path), "%s", optarg);
            break;
        case 1006: {
            char *end = NULL;
            errno = 0;
            long seconds = strtol(optarg, &end, 10);
            if (errno || end == optarg || *end || seconds < 0 || seconds > INT_MAX) {
                fprintf(stderr, "Invalid watch duration.\n");
                return 1;
            }
            watch_mode = true;
            ctx.watch_seconds = (int)seconds;
            break;
        }
        case 1009:
            if (strlen(optarg) >= sizeof(ctx.btf_path)) return 1;
            eph_fmt(ctx.btf_path, sizeof(ctx.btf_path), "%s", optarg);
            break;
        case 1007:
            list_detectors = true;
            break;
        case 1008:
            list_techniques = true;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    if (list_detectors) {
        eph_list_detectors();
        return 0;
    }

    if (list_techniques) {
        eph_list_techniques();
        return 0;
    }

    if (optind != argc || eph_validate_selection(&ctx, watch_mode) < 0) {
        fprintf(stderr, "Invalid detector selection or incompatible input options. Offline dumps require --kallsyms and memory detectors.\n");
        return 1;
    }
    if (eph_ctx_init(&ctx) < 0) {
        eph_ctx_free(&ctx);
        fprintf(stderr, "Failed to initialize Ephedrine context.\n");
        return 1;
    }

    if (watch_mode) {
        int rc = eph_watch_bpf_sensor(&ctx);
        eph_ctx_free(&ctx);
        return rc < 0 ? 1 : 0;
    }

    eph_report_t report;
    eph_report_init(&report);
    eph_run_detectors(&ctx, &report);

    if (ctx.json_output) {
        eph_report_print_json(&ctx, &report);
    } else {
        eph_report_print_text(&ctx, &report);
    }

    int exit_code = eph_report_exit_code(&report);

    eph_report_free(&report);
    eph_ctx_free(&ctx);
    return exit_code;
}
