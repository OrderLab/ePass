// arena map creation limits on the running kernel (6.12.120): which (max_entries, map_extra, flags) are accepted
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#define PG 4096ull
static void t(const char *what, unsigned key, unsigned val, unsigned long long pages, unsigned long long extra, unsigned flags)
{
	LIBBPF_OPTS(bpf_map_create_opts, o, .map_flags = flags, .map_extra = extra);
	int fd = bpf_map_create(BPF_MAP_TYPE_ARENA, "arena_t", key, val, pages, &o);
	printf("%-58s pages=%-8llu extra=%#llx flags=%#x -> %s\n", what, pages, extra, flags, fd >= 0 ? "OK" : strerror(errno));
	if (fd >= 0) close(fd);
}
int main(void)
{
	t("1 page, no map_extra", 0, 0, 1, 0, BPF_F_MMAPABLE);
	t("4096 pages (16 MiB) at 1<<44 (what the benchmark uses)", 0, 0, 4096, 1ull << 44, BPF_F_MMAPABLE);
	t("1M pages = 4 GiB at 1<<44", 0, 0, 1u << 20, 1ull << 44, BPF_F_MMAPABLE);
	t("1M+1 pages (just over 4 GiB)", 0, 0, (1u << 20) + 1, 1ull << 44, BPF_F_MMAPABLE);
	t("1M pages, map_extra not 4 GiB aligned (+0x1000)", 0, 0, 1u << 20, (1ull << 44) + 0x1000, BPF_F_MMAPABLE);
	t("4096 pages, map_extra + 8 MiB (stays inside one 4 GiB window)", 0, 0, 4096, (1ull << 44) + (8ull << 20), BPF_F_MMAPABLE);
	t("4096 pages, window crosses a 4 GiB boundary", 0, 0, 4096, (1ull << 44) + (4ull << 30) - (8ull << 20), BPF_F_MMAPABLE);
	t("map_extra not page aligned", 0, 0, 16, (1ull << 44) + 8, BPF_F_MMAPABLE);
	t("without BPF_F_MMAPABLE", 0, 0, 4096, 1ull << 44, 0);
	t("max_entries = 0", 0, 0, 0, 1ull << 44, BPF_F_MMAPABLE);
	t("key_size != 0", 4, 0, 4096, 1ull << 44, BPF_F_MMAPABLE);
	t("value_size != 0", 0, 8, 4096, 1ull << 44, BPF_F_MMAPABLE);
	return 0;
}
