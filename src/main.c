#include "ephedrine.h"

#include <getopt.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n"
           "Ephedrine (%s) — self-contained Linux rootkit detection binary\n\n"
           "Options:\n"
           "  -e, --engine <name>      Run only one engine (cross_view, kernel_integrity,\n"
           "                           persistence, behavioral, out_of_band, platform, evidence, file_integrity)\n"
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
           "      --tpm-quote <path>       Raw TPM2 quote attestation bytes\n"
           "      --tpm-signature <path>   TPMT_SIGNATURE binary\n"
           "      --tpm-ak <path>          Enrolled AK public key PEM\n"
           "      --tpm-pcrs <path>        Captured selected SHA256 PCR values\n"
           "      --tpm-policy <path>      Approved PCR selection and values\n"
           "      --tpm-nonce <hex>        Current expected quote challenge\n"
           "      --keylime-url <https>   Verifier base URL\n"
           "      --keylime-agent <id>     Enrolled agent identity\n"
           "      --keylime-ca <path>      Trusted verifier CA bundle\n"
           "      --keylime-client-cert <path> Mutual TLS certificate\n"
           "      --keylime-client-key <path> Mutual TLS private key\n"
           "      --keylime-api-version <version> Supported API (default 2.4)\n"
           "      --keylime-policy-digest <hex> Pinned returned policy bytes\n"
           "      --keylime-max-age <sec>  Maximum successful attestation age\n"
           "      --profile <all|core>    All detectors or original 13 core checks\n"
           "      --task-inventory <path>  Snapshot-bound process leader inventory\n"
           "      --page-table-root <hex> Physical x86-64 4-level page-table root\n"
           "      --acquisition-id <id>   Snapshot/inventory acquisition identity\n"
           "      --baseline <path>       File SHA-256 manifest\n"
           "      --baseline-digest <hex> Pinned SHA-256 of exact manifest bytes\n"
           "      --filesystem-root <dir> Relocate manifest paths under this root\n"
           "      --firmware-image <path> Read-only firmware acquisition artifact\n"
           "      --firmware-baseline <path> Operator-reference artifact digest\n"
           "      --evidence <path>       Signed external verifier receipt\n"
           "      --evidence-artifact <path> Bind receipt to these acquisition bytes\n"
           "      --evidence-signature <path> Detached receipt signature\n"
           "      --evidence-key <path>   Pinned verifier public key\n"
           "      --expected-nonce <value> Fresh verifier challenge\n"
           "      --expected-device <id>  Enrolled device identity\n"
           "      --expected-policy <id>  Approved verifier policy identity\n"
           "      --evidence-max-age <sec> Maximum evidence age (default 300)\n"
           "      --list-detectors     List registered detectors and exit\n"
           "      --list-techniques    List built-in technique taxonomy and exit\n"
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
        {"task-inventory", required_argument, NULL, 1100},
        {"acquisition-id", required_argument, NULL, 1101},
        {"baseline", required_argument, NULL, 1102},
        {"baseline-digest", required_argument, NULL, 1103},
        {"filesystem-root", required_argument, NULL, 1104},
        {"firmware-image", required_argument, NULL, 1105},
        {"firmware-baseline", required_argument, NULL, 1106},
        {"evidence", required_argument, NULL, 1107},
        {"evidence-signature", required_argument, NULL, 1108},
        {"evidence-key", required_argument, NULL, 1109},
        {"expected-nonce", required_argument, NULL, 1110},
        {"expected-device", required_argument, NULL, 1111},
        {"expected-policy", required_argument, NULL, 1112},
        {"evidence-artifact", required_argument, NULL, 1203},
        {"tpm-quote", required_argument, NULL, 1300},
        {"tpm-signature", required_argument, NULL, 1301},
        {"tpm-ak", required_argument, NULL, 1302},
        {"tpm-pcrs", required_argument, NULL, 1303},
        {"tpm-policy", required_argument, NULL, 1304},
        {"tpm-nonce", required_argument, NULL, 1305},
        {"keylime-url", required_argument, NULL, 1306},
        {"keylime-agent", required_argument, NULL, 1307},
        {"keylime-ca", required_argument, NULL, 1308},
        {"keylime-client-cert", required_argument, NULL, 1309},
        {"keylime-client-key", required_argument, NULL, 1310},
        {"keylime-api-version", required_argument, NULL, 1311},
        {"keylime-policy-digest", required_argument, NULL, 1312},
        {"keylime-max-age", required_argument, NULL, 1400},
        {"profile", required_argument, NULL, 1202},
        {"page-table-root", required_argument, NULL, 1200},
        {"evidence-max-age", required_argument, NULL, 1201},
        {"help",            no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "e:d:jvh", long_opts, NULL)) != -1) {
        if ((opt >= 1306 && opt <= 1312) || opt == 1400) ctx.keylime_requested = true;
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
            if (!*optarg || strlen(optarg) >= sizeof(ctx.detector_filter)) return 1;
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
            if (!*optarg || strlen(optarg) >= sizeof(ctx.memdump_path)) return 1;
            eph_fmt(ctx.memdump_path, sizeof(ctx.memdump_path), "%s", optarg);
            break;
        case 1003:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.kallsyms_path)) return 1;
            eph_fmt(ctx.kallsyms_path, sizeof(ctx.kallsyms_path), "%s", optarg);
            break;
        case 1004:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.vmlinux_path)) return 1;
            eph_fmt(ctx.vmlinux_path, sizeof(ctx.vmlinux_path), "%s", optarg);
            break;
        case 1005:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.bpf_obj_path)) return 1;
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
            if (!*optarg || strlen(optarg) >= sizeof(ctx.btf_path)) return 1;
            eph_fmt(ctx.btf_path, sizeof(ctx.btf_path), "%s", optarg);
            break;
        case 1100:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.task_inventory_path)) return 1;
            eph_fmt(ctx.task_inventory_path, sizeof(ctx.task_inventory_path), "%s", optarg);
            break;
        case 1101:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.acquisition_id)) return 1;
            eph_fmt(ctx.acquisition_id, sizeof(ctx.acquisition_id), "%s", optarg);
            break;
        case 1102:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.baseline_path)) return 1;
            eph_fmt(ctx.baseline_path, sizeof(ctx.baseline_path), "%s", optarg);
            break;
        case 1103:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.baseline_digest)) return 1;
            eph_fmt(ctx.baseline_digest, sizeof(ctx.baseline_digest), "%s", optarg);
            break;
        case 1104:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.filesystem_root)) return 1;
            eph_fmt(ctx.filesystem_root, sizeof(ctx.filesystem_root), "%s", optarg);
            break;
        case 1105:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.firmware_image_path)) return 1;
            eph_fmt(ctx.firmware_image_path, sizeof(ctx.firmware_image_path), "%s", optarg);
            break;
        case 1106:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.firmware_baseline_path)) return 1;
            eph_fmt(ctx.firmware_baseline_path, sizeof(ctx.firmware_baseline_path), "%s", optarg);
            break;
        case 1107:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.evidence_path)) return 1;
            eph_fmt(ctx.evidence_path, sizeof(ctx.evidence_path), "%s", optarg);
            break;
        case 1108:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.evidence_signature_path)) return 1;
            eph_fmt(ctx.evidence_signature_path, sizeof(ctx.evidence_signature_path), "%s", optarg);
            break;
        case 1109:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.evidence_key_path)) return 1;
            eph_fmt(ctx.evidence_key_path, sizeof(ctx.evidence_key_path), "%s", optarg);
            break;
        case 1110:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.expected_nonce)) return 1;
            eph_fmt(ctx.expected_nonce, sizeof(ctx.expected_nonce), "%s", optarg);
            break;
        case 1111:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.expected_device)) return 1;
            eph_fmt(ctx.expected_device, sizeof(ctx.expected_device), "%s", optarg);
            break;
        case 1112:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.expected_policy)) return 1;
            eph_fmt(ctx.expected_policy, sizeof(ctx.expected_policy), "%s", optarg);
            break;
        case 1300:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_quote_path)) return 1;
            eph_fmt(ctx.tpm_quote_path, sizeof(ctx.tpm_quote_path), "%s", optarg);
            break;
        case 1301:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_signature_path)) return 1;
            eph_fmt(ctx.tpm_signature_path, sizeof(ctx.tpm_signature_path), "%s", optarg);
            break;
        case 1302:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_ak_path)) return 1;
            eph_fmt(ctx.tpm_ak_path, sizeof(ctx.tpm_ak_path), "%s", optarg);
            break;
        case 1303:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_pcrs_path)) return 1;
            eph_fmt(ctx.tpm_pcrs_path, sizeof(ctx.tpm_pcrs_path), "%s", optarg);
            break;
        case 1304:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_policy_path)) return 1;
            eph_fmt(ctx.tpm_policy_path, sizeof(ctx.tpm_policy_path), "%s", optarg);
            break;
        case 1305:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.tpm_nonce)) return 1;
            eph_fmt(ctx.tpm_nonce, sizeof(ctx.tpm_nonce), "%s", optarg);
            break;
        case 1306:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_url)) return 1;
            eph_fmt(ctx.keylime_url, sizeof(ctx.keylime_url), "%s", optarg);
            break;
        case 1307:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_agent_id)) return 1;
            eph_fmt(ctx.keylime_agent_id, sizeof(ctx.keylime_agent_id), "%s", optarg);
            break;
        case 1308:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_ca_path)) return 1;
            eph_fmt(ctx.keylime_ca_path, sizeof(ctx.keylime_ca_path), "%s", optarg);
            break;
        case 1309:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_client_cert_path)) return 1;
            eph_fmt(ctx.keylime_client_cert_path, sizeof(ctx.keylime_client_cert_path), "%s", optarg);
            break;
        case 1310:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_client_key_path)) return 1;
            eph_fmt(ctx.keylime_client_key_path, sizeof(ctx.keylime_client_key_path), "%s", optarg);
            break;
        case 1311:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_api_version)) return 1;
            eph_fmt(ctx.keylime_api_version, sizeof(ctx.keylime_api_version), "%s", optarg);
            break;
        case 1312:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.keylime_policy_digest)) return 1;
            eph_fmt(ctx.keylime_policy_digest, sizeof(ctx.keylime_policy_digest), "%s", optarg);
            break;
        case 1400: {
            char *end = NULL;
            errno = 0;
            unsigned long age = strtoul(optarg, &end, 10);
            if (errno || !*optarg || *optarg == '-' || *end || !age || age > 86400) return 1;
            ctx.keylime_max_age = (unsigned int)age;
            break;
        }
        case 1203:
            if (!*optarg || strlen(optarg) >= sizeof(ctx.evidence_artifact_path)) return 1;
            eph_fmt(ctx.evidence_artifact_path, sizeof(ctx.evidence_artifact_path), "%s", optarg);
            break;
        case 1202:
            if (strcmp(optarg, "core") && strcmp(optarg, "all")) return 1;
            ctx.core_profile = !strcmp(optarg, "core");
            break;
        case 1200: {
            char *end = NULL;
            errno = 0;
            ctx.page_table_root = strtoull(optarg, &end, 16);
            if (errno || !isxdigit((unsigned char)*optarg) || *end || !ctx.page_table_root || ctx.page_table_root >= (1ULL << 52) || (ctx.page_table_root & 4095)) return 1;
            break;
        }
        case 1201: {
            char *end = NULL;
            errno = 0;
            unsigned long age = strtoul(optarg, &end, 10);
            if (errno || !*optarg || *optarg == '-' || *end || !age || age > 86400) return 1;
            ctx.evidence_max_age = (unsigned int)age;
            break;
        }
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
