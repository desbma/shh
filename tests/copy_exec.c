/* Copy a file given as first argument to the path given as second, then execute the copy without arguments, which
 * exits successfully */

#include <err.h>
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) {
        return 0;
    }
    int in = open(argv[1], O_RDONLY);
    if (in < 0) {
        err(1, "open %s", argv[1]);
    }
    int out = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (out < 0) {
        err(1, "open %s", argv[2]);
    }
    char buf[65536];
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        if (write(out, buf, n) != n) {
            err(1, "write");
        }
    }
    if (n < 0) {
        err(1, "read");
    }
    close(in);
    close(out);
    char *args[] = {argv[2], NULL};
    execv(argv[2], args);
    err(1, "execv");
}
