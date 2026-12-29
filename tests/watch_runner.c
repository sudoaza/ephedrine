/* Mock only the kernel-facing APIs. The original loader and poller run intact. */
#define syscall review_syscall
#define ioctl review_ioctl
#define sysconf review_sysconf
#define mmap review_mmap
#define munmap review_munmap
#define poll review_poll
#define close review_close
#include "../src/detectors/behavioral.c"
#include <stdarg.h>

static int cpus_seen;
static int next_fd = 200;
static const char *mode;

long review_syscall(long number, ...) {
    va_list args;
    va_start(args, number);
    if (number == SYS_bpf) {
        int command = va_arg(args, int);
        union bpf_attr *attr = va_arg(args, union bpf_attr *);
        if (command == BPF_MAP_LOOKUP_ELEM) {
            *(uint64_t *)(uintptr_t)attr->value = strcmp(mode, "loss") == 0 ? 1 : 0;
            va_end(args);
            return 0;
        }
        va_end(args);
        return next_fd++;
    }
    if (number == SYS_perf_event_open) {
        (void)va_arg(args, void *);
        (void)va_arg(args, int);
        int cpu = va_arg(args, int);
        cpus_seen |= 1 << cpu;
        va_end(args);
        if (cpu == 1 && strcmp(mode, "partial") == 0) { errno = EPERM; return -1; }
        return next_fd++;
    }
    va_end(args);
    errno = ENOSYS;
    return -1;
}

int review_ioctl(int fd, unsigned long request, ...) { (void)fd; (void)request; return 0; }
long review_sysconf(int name) { return name == _SC_NPROCESSORS_CONF ? 2 : 4096; }
int review_close(int fd) { (void)fd; return 0; }
void *review_mmap(void *address, size_t length, int prot, int flags, int fd, off_t offset) {
    (void)address; (void)prot; (void)flags; (void)fd; (void)offset;
    if (!strcmp(mode, "mmap")) { errno = ENOMEM; return MAP_FAILED; }
    return calloc(1, length);
}
int review_munmap(void *address, size_t length) { (void)length; free(address); return 0; }
int review_poll(struct pollfd *fds, nfds_t count, int timeout) {
    (void)fds; (void)count; (void)timeout;
    if (!strcmp(mode, "poll")) { errno = EIO; return -1; }
    g_watch_stop = 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    mode = argv[3];
    eph_ctx_t ctx;
    eph_ctx_defaults(&ctx);
    ctx.json_output = true;
    eph_fmt(ctx.bpf_obj_path, sizeof(ctx.bpf_obj_path), "%s", argv[1]);
    eph_fmt(ctx.sys_root, sizeof(ctx.sys_root), "%s", argv[2]);
    int rc = eph_watch_bpf_sensor(&ctx);
    printf("{\"result\": %d, \"cpus_seen\": %d}\n", rc, cpus_seen);
    return 0;
}
