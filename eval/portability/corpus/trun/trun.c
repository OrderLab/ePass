// trun: load one program of an object (optionally through the ePass hook, env LIBBPF_ENABLE_EPASS/GOPT) and run it with
// BPF_PROG_TEST_RUN on stdin-supplied packets.  usage: trun obj.o prog [nq] < cases   (cases: "a b" decimal/hex u64 per line)
// prints "retval q0 ... q9" (hex) per case; "LOAD FAILED err" and the verifier log tail when the kernel rejects the program.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static char vlog[1 << 24];

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_program *prog, *p;
	int nq = argc > 3 ? atoi(argv[3]) : 10;
	char line[256];

	if (argc < 3)
		return 2;
	obj = bpf_object__open_file(argv[1], NULL);
	if (!obj) { printf("OPEN FAILED %d\n", -errno); return 1; }
	prog = bpf_object__find_program_by_name(obj, argv[2]);
	if (!prog) { printf("NO PROG\n"); return 1; }
	bpf_object__for_each_program(p, obj)
		bpf_program__set_autoload(p, p == prog);
	bpf_program__set_log_buf(prog, vlog, sizeof(vlog));
	bpf_program__set_log_level(prog, 1);
	int err = bpf_object__load(obj);
	if (err) {
		size_t n = strlen(vlog);
		printf("LOAD FAILED %d\n%s\n", err, n > 600 ? vlog + n - 600 : vlog);
		return 1;
	}
	printf("LOADED insns=%zu\n", bpf_program__insn_cnt(prog));
	int fd = bpf_program__fd(prog);
	while (fgets(line, sizeof(line), stdin)) {
		unsigned long long q[16] = { 0 };
		unsigned char in[128] = { 0 }, out[128] = { 0 };
		if (sscanf(line, "%lli %lli", (long long *)&q[0], (long long *)&q[1]) < 1)
			continue;
		memcpy(in, q, 16);
		LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = in, .data_size_in = sizeof(in), .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
		err = bpf_prog_test_run_opts(fd, &o);
		if (err) { printf("RUN FAILED %d\n", -errno); continue; }
		printf("ret=%u", o.retval);
		for (int i = 0; i < nq; i++) {
			unsigned long long v;
			memcpy(&v, out + 8 * i, 8);
			printf(" %llx", v);
		}
		printf("\n");
	}
	return 0;
}
