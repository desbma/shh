/* Make a getpid syscall through the compat ABI given as argument, `ia32` or `x32`, from a 64-bit x86 program */

#include <err.h>
#include <errno.h>
#include <string.h>

int main(int argc, char *argv[]) {
    if (argc != 2) {
        errx(2, "Usage: %s ia32|x32", argv[0]);
    }
    long ret;
    if (strcmp(argv[1], "ia32") == 0) {
        /* getpid of the 32-bit x86 ABI */
        __asm__ volatile("int $0x80" : "=a"(ret) : "a"(20L) : "r8", "r9", "r10", "r11", "memory");
    } else if (strcmp(argv[1], "x32") == 0) {
        /* getpid of the x32 ABI, which kernels without it fail with ENOSYS */
        __asm__ volatile("syscall" : "=a"(ret) : "a"(39L | 0x40000000L) : "rcx", "r11", "memory");
        if (ret == -ENOSYS) {
            ret = 0;
        }
    } else {
        errx(2, "Unknown ABI: %s", argv[1]);
    }
    if (ret < 0) {
        errno = (int)-ret;
        err(1, "getpid");
    }
    return 0;
}
