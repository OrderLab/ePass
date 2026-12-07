// SPDX-License-Identifier: GPL-2.0-only
/*
 * Compare what a kernel accepts with and without ePass in user space.
 *
 *   epass_load [-v] obj.o...        load every program of every object
 *   epass_load --vmlinux-h <image>  print a vmlinux.h from the BTF of a
 *                                   kernel image (vmlinux, or a raw BTF file)
 *
 * Each program is loaded alone, twice: with LIBBPF_ENABLE_EPASS=0 and with
 * LIBBPF_ENABLE_EPASS=1 (the ePass hook of third-party/ePass-libbpf, which
 * this tool is linked against). LIBBPF_EPASS_GOPT and LIBBPF_EPASS_POPT pass
 * through. A program is "compiled" when the hook replaced its instructions
 * and "fallback" when it loaded the original program instead. The last line
 * is a summary; the exit status is 0 when every program the kernel accepts
 * without ePass is also accepted with it and ePass compiled at least one.
 * Run it as root, in a guest.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

static bool verbose;
static bool epass_ran;		/* the hook replaced the instructions */
static char epass_note[256];	/* why it did not */

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	char msg[1024];

	(void)level;
	vsnprintf(msg, sizeof(msg), fmt, ap);
	if (strstr(msg, ": ePass ") && strstr(msg, " instructions")) {
		epass_ran = true;
	} else if (strstr(msg, "ePass failed") || strstr(msg, "ePass rejected")) {
		snprintf(epass_note, sizeof(epass_note), "%.200s", msg);
		epass_note[strcspn(epass_note, "\n")] = 0;
	}
	if (verbose)
		fputs(msg, stderr);
	return 0;
}

/* Load program NAME of the object at PATH alone: 0 if accepted, else -errno. */
static int load_program(const char *path, const char *name)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p;
	int err;

	if (!obj)
		return errno ? -errno : -EINVAL;
	bpf_object__for_each_program(p, obj)
		bpf_program__set_autoload(p, !strcmp(bpf_program__name(p), name));
	err = bpf_object__load(obj);
	bpf_object__close(obj);
	return err;
}

static const char *verdict(int err, char *buf, size_t len)
{
	if (!err)
		return "accepted";
	snprintf(buf, len, "rejected(%s)", strerror(-err));
	return buf;
}

static int run(int nobj, char **objs)
{
	int programs = 0, accepted_off = 0, accepted_on = 0, compiled = 0, fallback = 0, lost = 0;

	libbpf_set_print(print_fn);
	for (int i = 0; i < nobj; i++) {
		struct bpf_object *obj = bpf_object__open_file(objs[i], NULL);
		struct bpf_program *p;
		char **names = NULL;
		int n = 0;

		if (!obj) {
			printf("%s: cannot open: %s\n", objs[i], strerror(errno));
			continue;
		}
		bpf_object__for_each_program(p, obj) {
			names = realloc(names, (n + 1) * sizeof(*names));
			if (!names || !(names[n++] = strdup(bpf_program__name(p))))
				return 2;
		}
		bpf_object__close(obj);

		for (int k = 0; k < n; k++) {
			char a[96], b[96];
			int off, on;

			setenv("LIBBPF_ENABLE_EPASS", "0", 1);
			off = load_program(objs[i], names[k]);
			setenv("LIBBPF_ENABLE_EPASS", "1", 1);
			epass_ran = false;
			epass_note[0] = 0;
			on = load_program(objs[i], names[k]);

			programs++;
			accepted_off += !off;
			accepted_on += !on;
			compiled += epass_ran;
			fallback += !epass_ran;
			lost += !off && on;
			printf("%s:%s ePass off %s, on %s, %s%s%s\n", objs[i], names[k],
			       verdict(off, a, sizeof(a)), verdict(on, b, sizeof(b)),
			       epass_ran ? "compiled" : "fallback", epass_note[0] ? ": " : "", epass_note);
			if (!off && on)
				printf("LOST %s:%s\n", objs[i], names[k]);
			free(names[k]);
		}
		free(names);
	}
	printf("SUMMARY programs=%d accepted_off=%d compiled=%d fallback=%d accepted_on=%d lost=%d\n",
	       programs, accepted_off, compiled, fallback, accepted_on, lost);
	if (lost || !compiled) {
		printf("epass_load: FAIL (%d accepted without ePass but rejected with it, %d compiled)\n", lost, compiled);
		return 1;
	}
	printf("epass_load: PASS\n");
	return 0;
}

static void emit(void *ctx, const char *fmt, va_list ap)
{
	(void)ctx;
	vprintf(fmt, ap);
}

static int vmlinux_h(const char *path)
{
	struct btf *btf = btf__parse(path, NULL);
	struct btf_dump *d;

	if (!btf) {
		fprintf(stderr, "epass_load: no BTF in %s: %s\n", path, strerror(errno));
		return 1;
	}
	d = btf_dump__new(btf, emit, NULL, NULL);
	if (!d)
		return 1;
	printf("#ifndef __VMLINUX_H__\n#define __VMLINUX_H__\n\n"
	       "#ifndef BPF_NO_PRESERVE_ACCESS_INDEX\n"
	       "#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)\n"
	       "#endif\n\n");
	for (__u32 id = 1; id < btf__type_cnt(btf); id++)
		if (btf_dump__dump_type(d, id))
			return 1;
	printf("\n#ifndef BPF_NO_PRESERVE_ACCESS_INDEX\n#pragma clang attribute pop\n#endif\n\n"
	       "#endif /* __VMLINUX_H__ */\n");
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "--vmlinux-h"))
		return vmlinux_h(argv[2]);
	if (argc > 1 && !strcmp(argv[1], "-v")) {
		verbose = true;
		argc--, argv++;
	}
	if (argc < 2) {
		fprintf(stderr, "usage: epass_load [-v] obj.o...\n       epass_load --vmlinux-h <vmlinux>\n");
		return 2;
	}
	return run(argc - 1, argv + 1);
}
