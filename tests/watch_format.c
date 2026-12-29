#include "../src/detectors/behavioral.c"
int main(void) {
    eph_ctx_t ctx;
    eph_ctx_defaults(&ctx);
    ctx.json_output = true;
    struct eph_bpf_event event = {0};
    event.type = EPH_EVT_MODULE_LOAD;
    memcpy(event.comm, "a\"b\\c\n\t", 8);
    handle_bpf_event(&ctx, &event);
    memset(event.comm, 'x', sizeof(event.comm));
    handle_bpf_event(&ctx, &event);
    memset(event.comm, 0, sizeof(event.comm));
    memcpy(event.comm, "\xff\xc3\xa9", 3);
    handle_bpf_event(&ctx, &event);
    return 0;
}
