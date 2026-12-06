/* Tell QEMU's isa-debug-exit device to quit: exit code 33 = pass, 35 = fail. */
#include <sys/io.h>
int main(int argc, char **argv)
{
	if (ioperm(0xf4, 4, 1))
		return 1;
	outl(argc > 1 && argv[1][0] == '0' ? 0x10 : 0x11, 0xf4);
	return 1;
}
