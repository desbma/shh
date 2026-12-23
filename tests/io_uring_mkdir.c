/* Create then remove a directory given as argument, unless an io_uring ring can be created, and print which */

#include <err.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        errx(1, "Expected a directory path");
    }
    const char *path = argv[1];
    struct io_uring_params params = {0};
    if (syscall(SYS_io_uring_setup, 1, &params) >= 0) {
        puts("io_uring");
        return 0;
    }
    if (mkdir(path, 0755) < 0) {
        err(1, "mkdir %s", path);
    }
    if (rmdir(path) < 0) {
        err(1, "rmdir %s", path);
    }
    puts("syscalls");
    return 0;
}
