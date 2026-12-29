#include "ephedrine.h"
#include <stdlib.h>
#include <string.h>

/* Relocate live reads into an isolated fixture tree for CLI regression tests. */
int __real_eph_ctx_init(eph_ctx_t *ctx);
int __wrap_eph_ctx_init(eph_ctx_t *ctx) {
    const char *root = getenv("EPH_TEST_ROOT");
    if (!root) return -1;
    eph_fmt(ctx->proc_root, sizeof(ctx->proc_root), "%s/proc", root);
    eph_fmt(ctx->sys_root, sizeof(ctx->sys_root), "%s/sys", root);
    eph_fmt(ctx->etc_root, sizeof(ctx->etc_root), "%s/etc", root);
    if (strcmp(ctx->filesystem_root, "/") == 0)
        eph_fmt(ctx->filesystem_root, sizeof(ctx->filesystem_root), "%s", root);
    return __real_eph_ctx_init(ctx);
}
