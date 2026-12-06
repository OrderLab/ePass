#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
struct ctx { unsigned long long out[8]; };
int main(int argc, char **argv)
{
	struct bpf_object *o = bpf_object__open_file(argv[1], NULL);
	struct bpf_program *p;
	if (o && argc > 2)
		bpf_object__for_each_program(p, o)
			bpf_program__set_autoload(p, !strcmp(bpf_program__name(p), argv[2]));
	if (!o || bpf_object__load(o)) { fprintf(stderr, "load failed\n"); return 1; }
	bpf_object__for_each_program(p, o) {
		if (bpf_program__fd(p) < 0) continue;
		struct ctx c; memset(&c, 0, sizeof c);
		for (int k = 0; k < 5 && 3 + k < argc; k++) c.out[k] = strtoull(argv[3 + k], 0, 0);
		LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &c, .ctx_size_in = sizeof c);
		int rc = bpf_prog_test_run_opts(bpf_program__fd(p), &opts);
		printf("%-14s rc=%d ret=%d out:", bpf_program__name(p), rc, opts.retval);
		for (int i = 0; i < 8; i++) printf(" %#llx", c.out[i]);
		printf("\n");
	}
	return 0;
}
