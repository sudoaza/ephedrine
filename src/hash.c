#define _GNU_SOURCE
#include "ephedrine.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* SHA-256 compression and padding as specified by FIPS 180-4. Used only for
 * integrity comparisons. Known-answer and streaming tests cover this module. */
typedef struct { uint32_t h[8]; uint64_t bytes; size_t used; unsigned char block[64]; } sha256_t;
static uint32_t rotate(uint32_t x, unsigned int n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t constants[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static void compress(sha256_t *s) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        const unsigned char *p = s->block + i * 4;
        w[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t a = rotate(w[i-15],7) ^ rotate(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t b = rotate(w[i-2],17) ^ rotate(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + a + w[i-7] + b;
    }
    uint32_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (size_t i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotate(e,6)^rotate(e,11)^rotate(e,25)) + ((e&f)^(~e&g)) + constants[i] + w[i];
        uint32_t t2 = (rotate(a,2)^rotate(a,13)^rotate(a,22)) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}
static void initialize(sha256_t *s) {
    *s = (sha256_t){.h={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}};
}
static void update(sha256_t *s, const void *input, size_t len) {
    const unsigned char *p = input;
    s->bytes += len;
    while (len) {
        size_t n = 64 - s->used;
        if (n > len) n = len;
        memcpy(s->block + s->used, p, n);
        s->used += n; p += n; len -= n;
        if (s->used == 64) { compress(s); s->used = 0; }
    }
}
static void finish(sha256_t *s, char hex[65]) {
    uint64_t bits = s->bytes * 8;
    s->block[s->used++] = 0x80;
    if (s->used > 56) { memset(s->block+s->used,0,64-s->used); compress(s); s->used=0; }
    memset(s->block+s->used,0,56-s->used);
    for (size_t i=0;i<8;i++) s->block[63-i]=(unsigned char)(bits>>(i*8));
    compress(s);
    const char digits[]="0123456789abcdef";
    for (size_t i=0;i<32;i++) { unsigned int b=(s->h[i/4]>>(24-8*(i%4)))&255; hex[i*2]=digits[b>>4]; hex[i*2+1]=digits[b&15]; }
    hex[64]=0;
}
void eph_sha256_bytes(const void *data, size_t len, char hex[65]) {
    sha256_t state; initialize(&state); update(&state,data,len); finish(&state,hex);
}
int eph_sha256_fd(int fd, char hex[65]) {
    if (syscall(SYS_lseek, fd, 0, SEEK_SET) < 0) return -errno;
    struct stat before, after;
    int rc = 0;
    if (fstat(fd,&before) < 0) { rc=-errno; goto done; }
    if (!S_ISREG(before.st_mode) || before.st_size < 0 || (uint64_t)before.st_size > UINT64_MAX/8) { rc=-EINVAL; goto done; }
    sha256_t state; initialize(&state);
    unsigned char buf[32768];
    uint64_t remaining = (uint64_t)before.st_size;
    while (remaining) {
        size_t want = remaining > sizeof(buf) ? sizeof(buf) : (size_t)remaining;
        ssize_t n = syscall(SYS_read,fd,buf,want);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { rc=n ? -errno : -EIO; goto done; }
        update(&state,buf,(size_t)n); remaining-=(size_t)n;
    }
    unsigned char extra;
    ssize_t tail;
    do { tail = syscall(SYS_read, fd, &extra, 1); } while (tail < 0 && errno == EINTR);
    if (tail != 0) { rc = tail < 0 ? -errno : -EAGAIN; goto done; }
    if (fstat(fd,&after) < 0) { rc=-errno; goto done; }
    if (before.st_size!=after.st_size || before.st_mtim.tv_sec!=after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec || before.st_ctim.tv_sec!=after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec) { rc=-EAGAIN; goto done; }
    finish(&state,hex);
done:
    return rc;
}
int eph_sha256_file(const char *path, char hex[65]) {
    int fd = eph_raw_openat(AT_FDCWD,path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return -errno;
    int rc = eph_sha256_fd(fd, hex);
    syscall(SYS_close, fd);
    return rc;
}
