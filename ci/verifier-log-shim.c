// LD_PRELOAD diagnostic for ci/stress-compare.py: before each BPF_PROG_LOAD
// issued through glibc syscall(3), a throwaway load with a level-2 verifier
// log is written to $HONK_VERIFIER_LOG_DIR/<prog_name>.log. The caller's own
// load then runs unchanged, so its result and errno are the real ones.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LOG_SIZE (512u << 20)

typedef long (*syscall_fn)(long, ...);

static void dump_verifier_log(const union bpf_attr *orig, unsigned long size) {
    const char *dir = getenv("HONK_VERIFIER_LOG_DIR");
    if (!dir || orig->log_level)
        return;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    memcpy(&attr, orig, size < sizeof(attr) ? size : sizeof(attr));
    char *buf = mmap(NULL, LOG_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (buf == MAP_FAILED)
        return;
    buf[0] = 0;
    attr.log_level = 2 | 4; /* BPF_LOG_LEVEL2 (per insn) | BPF_LOG_STATS */
    attr.log_size = LOG_SIZE;
    attr.log_buf = (unsigned long)buf;
    long fd = ((syscall_fn)dlsym(RTLD_NEXT, "syscall"))(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    int err = fd < 0 ? errno : 0;
    if (fd >= 0)
        close((int)fd);
    char name[sizeof(attr.prog_name) + 1] = {0};
    memcpy(name, attr.prog_name, sizeof(attr.prog_name));
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s.log", dir, name[0] ? name : "unnamed");
    FILE *out = fopen(path, "w");
    if (out) {
        fprintf(out, "# diagnostic load ret=%ld errno=%d\n", fd, err);
        fwrite(buf, 1, strnlen(buf, LOG_SIZE), out);
        fclose(out);
    }
    munmap(buf, LOG_SIZE);
}

long syscall(long number, ...) {
    static syscall_fn real;
    if (!real)
        real = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
    va_list ap;
    va_start(ap, number);
    long a[6];
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(ap, long);
    va_end(ap);
    if (number == SYS_bpf && a[0] == BPF_PROG_LOAD && a[1])
        dump_verifier_log((const union bpf_attr *)a[1], (unsigned long)a[2]);
    return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
