// rawrun: load raw eBPF instructions (little-endian 8-byte words) as BPF_PROG_TYPE_SYSCALL, run it once with
// BPF_PROG_TEST_RUN and print the return value. Run inside a guest only (never on the host).
// usage: rawrun <prog.bin> <ctx u64> [<ctx u64> ...]
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static char log_buf[1 << 20];

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s prog.bin ctx...\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 2; }
    static uint64_t insns[4096];
    size_t n = fread(insns, 8, 4096, f);
    fclose(f);
    uint64_t ctx[16] = {0};
    int nctx = argc - 2;
    if (nctx > 16) nctx = 16;
    for (int i = 0; i < nctx; i++) ctx[i] = strtoull(argv[2 + i], NULL, 0);

    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.prog_type = BPF_PROG_TYPE_SYSCALL;
    a.insns = (uint64_t)(uintptr_t)insns;
    a.insn_cnt = (uint32_t)n;
    a.license = (uint64_t)(uintptr_t)"GPL";
    a.log_buf = (uint64_t)(uintptr_t)log_buf;
    a.log_size = sizeof(log_buf);
    a.log_level = 1;
    a.prog_flags = BPF_F_SLEEPABLE; // "Syscall programs can only be sleepable"
    int fd = syscall(__NR_bpf, BPF_PROG_LOAD, &a, sizeof(a));
    if (fd < 0) {
        printf("%s: load failed: %s\n%s\n", argv[1], strerror(errno), log_buf);
        return 1;
    }
    const char *p = strstr(log_buf, "processed ");
    char line[160] = "";
    if (p) { size_t k = strcspn(p, "\n"); if (k > sizeof(line) - 1) k = sizeof(line) - 1; memcpy(line, p, k); line[k] = 0; }

    memset(&a, 0, sizeof(a));
    a.test.prog_fd = fd;
    a.test.ctx_in = (uint64_t)(uintptr_t)ctx;
    a.test.ctx_size_in = (uint32_t)(8 * nctx);
    if (syscall(__NR_bpf, BPF_PROG_TEST_RUN, &a, sizeof(a)) < 0) {
        printf("%s: test_run failed: %s\n", argv[1], strerror(errno));
        return 1;
    }
    printf("%s: %zu insns, loaded (%s), retval=%u\n", argv[1], n, line, a.test.retval);
    close(fd);
    return 0;
}
