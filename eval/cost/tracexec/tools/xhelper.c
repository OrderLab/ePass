// xhelper: exec through a chosen syscall. usage: xhelper at <path> [args..]   execveat(AT_FDCWD, path, ...)
//                                            xhelper fd <path> [args..]   open + execveat(fd, "", ..., AT_EMPTY_PATH)
//                                            xhelper rel <dir> <name> [args..]  execveat(dirfd(dir), name, ...)
// On i386 the same program uses int 0x80 (compat syscalls): execve = 11, execveat = 358.
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <sys/syscall.h>
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef SYS_execveat
#define SYS_execveat 358
#endif
int main(int argc, char **argv, char **envp)
{
	if (argc < 3) return 2;
	if (!strcmp(argv[1], "at")) { syscall(SYS_execveat, AT_FDCWD, argv[2], argv + 2, envp, 0); }
	else if (!strcmp(argv[1], "fd")) { int fd = open(argv[2], O_RDONLY); syscall(SYS_execveat, fd, "", argv + 2, envp, AT_EMPTY_PATH); }
	else if (!strcmp(argv[1], "rel") && argc > 3) { int d = open(argv[2], O_RDONLY | O_DIRECTORY); syscall(SYS_execveat, d, argv[3], argv + 3, envp, 0); }
	else if (!strcmp(argv[1], "ex")) { execve(argv[2], argv + 2, envp); }
	return 127;
}
