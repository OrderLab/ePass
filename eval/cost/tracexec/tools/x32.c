// freestanding i386 helper (no libc): 32-bit exec through the compat syscall entry (int 0x80)
//   x32 e <path> [args..]   execve (11)      x32 a <path> [args..]   execveat(AT_FDCWD, path, ...) (358)
static long sc5(long n, long a, long b, long c, long d, long e)
{
	long r;
	__asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
	return r;
}
void real_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);
	char **envp = argv + argc + 1;
	if (argc >= 3) {
		if (argv[1][0] == 'e') sc5(11, (long)argv[2], (long)(argv + 2), (long)envp, 0, 0);
		else if (argv[1][0] == 'a') sc5(358, -100, (long)argv[2], (long)(argv + 2), (long)envp, 0);
	}
	sc5(1, 127, 0, 0, 0, 0);
	for (;;) ;
}
__asm__(".globl _start\n_start:\n xor %ebp,%ebp\n mov %esp,%eax\n and $-16,%esp\n sub $12,%esp\n push %eax\n call real_start\n");
