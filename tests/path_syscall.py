"""Make a syscall of a kind on a path, both given as arguments."""

import ctypes
import errno
import os
import select
import shutil
import struct
import subprocess
import sys
import threading

EVENT_TIMEOUT_S = 5
# Values from <fcntl.h>, <linux/fs.h>, <linux/stat.h>, <sys/fanotify.h>,
# <sys/inotify.h> and <sys/mount.h>
AT_FDCWD = -100
AT_HANDLE_FID = 0x200
AT_SYMLINK_NOFOLLOW = 0x100
FAN_CLASS_NOTIF = 0
FAN_MARK_ADD = 1
FAN_MARK_MOUNT = 0x10
FAN_MODIFY = 2
FAN_REPORT_FID = 0x200
FILE_ATTR_SIZE_VER0 = 24
FS_IOC_FSSETXATTR = 0x401C5820
FS_IOC_SETFLAGS = 0x40086602
IN_MODIFY = 2
MAX_HANDLE_SZ = 128
MNT_DETACH = 2
MS_BIND = 0x1000
MS_PRIVATE = 1 << 18
MS_REC = 0x4000
RENAME_EXCHANGE = 2
STATX_BASIC_STATS = 0x7FF
# x86_64 syscall numbers
SYS_access = 21
SYS_faccessat = 269
SYS_faccessat2 = 439
SYS_fanotify_init = 300
SYS_fanotify_mark = 301
SYS_fchmod = 91
SYS_fchown = 93
SYS_file_getattr = 468
SYS_file_setattr = 469
SYS_fremovexattr = 199
SYS_fsetxattr = 190
SYS_getxattr = 191
SYS_getxattrat = 464
SYS_inotify_add_watch = 254
SYS_inotify_init1 = 294
SYS_ioctl = 16
SYS_lgetxattr = 192
SYS_listxattr = 194
SYS_listxattrat = 465
SYS_llistxattr = 195
SYS_lstat = 6
SYS_name_to_handle_at = 303
SYS_newfstatat = 262
SYS_open_tree = 428
SYS_openat2 = 437
SYS_pivot_root = 155
SYS_readlink = 89
SYS_readlinkat = 267
SYS_removexattrat = 466
SYS_setxattrat = 463
SYS_statfs = 137
SYS_statx = 332

kind, path = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
p = path.encode()
buf = ctypes.create_string_buffer(4096)
size = ctypes.c_size_t(len(buf))


def check(ret: int, allowed_errno: int | None = None) -> int:
    """Return a syscall result, raising its error unless the errno is allowed."""
    err = ctypes.get_errno()
    if ret < 0 and err != allowed_errno:
        raise OSError(err, os.strerror(err), path)
    return ret


def pivot_into_path() -> None:
    """Pivot into the path bound onto itself in a new mount namespace, and change directory to the new root."""
    os.unshare(os.CLONE_NEWNS)
    check(libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None))
    check(libc.mount(p, p, None, MS_BIND, None))
    os.chdir(path)
    check(libc.syscall(SYS_pivot_root, b".", b"."))
    check(libc.umount2(b".", MNT_DETACH))
    os.chdir("/")


match kind:
    case "access":
        check(libc.syscall(SYS_access, p, os.W_OK))
    case "chdir":
        os.chdir(path)
    case "chdir-fork":
        # A child changes its own working directory, then the parent makes a directory relative to its own
        os.chdir(path)
        if (pid := os.fork()) == 0:
            os.chdir("/")
            os._exit(0)
        os.waitpid(pid, 0)
        os.mkdir("rel")
        os.rmdir("rel")
    case "chdir-thread-exec":
        # A thread with its own working directory executes a program making a directory relative to it
        def exec_in_dir() -> None:
            """Execute a program from a working directory private to this thread."""
            os.unshare(os.CLONE_FS)
            os.chdir(path)
            os.execv(
                sys.executable,
                [sys.executable, "-c", "import os; os.mkdir('rel'); os.rmdir('rel')"],
            )

        thread = threading.Thread(target=exec_in_dir)
        thread.start()
        thread.join()
        sys.exit(1)
    case "chdir-vfork":
        # A child spawned with vfork changes its working directory, then executes a shell making a directory
        # relative to it
        subprocess.run(["sh", "-c", "mkdir rel && rmdir rel"], cwd=path, check=True)
    case "chroot":
        os.chroot(path)
    case "chroot-mkdir":
        # A directory made inside the new root by absolute path
        os.chroot(path)
        os.chdir("/")
        os.mkdir("/sub/new")
        os.rmdir("/sub/new")
    case "faccessat":
        check(libc.syscall(SYS_faccessat, AT_FDCWD, p, os.W_OK))
    case "faccessat2":
        check(libc.syscall(SYS_faccessat2, AT_FDCWD, p, os.W_OK, 0))
    case "fanotify_mark":
        fd = check(libc.syscall(SYS_fanotify_init, FAN_REPORT_FID, os.O_RDONLY))
        check(
            libc.syscall(
                SYS_fanotify_mark,
                fd,
                FAN_MARK_ADD,
                ctypes.c_uint64(FAN_MODIFY),
                AT_FDCWD,
                p,
            )
        )
    case "fanotify_mark-mount":
        # Wait for a write to the path from another process
        fd = check(libc.syscall(SYS_fanotify_init, FAN_CLASS_NOTIF, os.O_RDONLY))
        check(
            libc.syscall(
                SYS_fanotify_mark,
                fd,
                FAN_MARK_ADD | FAN_MARK_MOUNT,
                ctypes.c_uint64(FAN_MODIFY),
                AT_FDCWD,
                p,
            )
        )
        if not select.select([fd], [], [], EVENT_TIMEOUT_S)[0]:
            raise TimeoutError(f"No event from the mount of {path}")
    case "fchmod":
        check(libc.syscall(SYS_fchmod, os.open(path, os.O_RDONLY), 0o600))
    case "fchown":
        check(libc.syscall(SYS_fchown, os.open(path, os.O_RDONLY), -1, -1))
    case "file_getattr":
        check(
            libc.syscall(
                SYS_file_getattr,
                AT_FDCWD,
                p,
                buf,
                ctypes.c_size_t(FILE_ATTR_SIZE_VER0),
                0,
            )
        )
    case "file_setattr":
        check(
            libc.syscall(
                SYS_file_setattr,
                AT_FDCWD,
                p,
                buf,
                ctypes.c_size_t(FILE_ATTR_SIZE_VER0),
                0,
            )
        )
    case "fremovexattr":
        check(
            libc.syscall(SYS_fremovexattr, os.open(path, os.O_RDONLY), b"user.absent"),
            errno.ENODATA,
        )
    case "fsetxattr":
        value = b"value"
        check(
            libc.syscall(
                SYS_fsetxattr,
                os.open(path, os.O_RDONLY),
                b"user.test",
                value,
                ctypes.c_size_t(len(value)),
                0,
            )
        )
    case "getxattr":
        check(libc.syscall(SYS_getxattr, p, b"user.absent", buf, size), errno.ENODATA)
    case "getxattrat":
        # struct xattr_args: value pointer, size, flags
        args = struct.pack("QII", ctypes.addressof(buf), len(buf), 0)
        check(
            libc.syscall(
                SYS_getxattrat,
                AT_FDCWD,
                p,
                0,
                b"user.absent",
                args,
                ctypes.c_size_t(len(args)),
            ),
            errno.ENODATA,
        )
    case "inotify_add_watch":
        check(
            libc.syscall(
                SYS_inotify_add_watch,
                check(libc.syscall(SYS_inotify_init1, 0)),
                p,
                IN_MODIFY,
            )
        )
    case "ioctl-fssetxattr":
        # Zeroed struct fsxattr, the attributes of a new tmpfs file
        check(
            libc.syscall(SYS_ioctl, os.open(path, os.O_RDONLY), FS_IOC_FSSETXATTR, buf)
        )
    case "ioctl-setflags":
        # Zeroed flags, those of a new tmpfs file
        check(libc.syscall(SYS_ioctl, os.open(path, os.O_RDONLY), FS_IOC_SETFLAGS, buf))
    case "lgetxattr":
        check(libc.syscall(SYS_lgetxattr, p, b"user.absent", buf, size), errno.ENODATA)
    case "listxattr":
        check(libc.syscall(SYS_listxattr, p, buf, size))
    case "listxattrat":
        check(libc.syscall(SYS_listxattrat, AT_FDCWD, p, 0, buf, size))
    case "llistxattr":
        check(libc.syscall(SYS_llistxattr, p, buf, size))
    case "list-usr-mkdir":
        # The process lists /usr, then makes a directory inside the path
        os.listdir("/usr")
        os.mkdir(path + "/new")
        os.rmdir(path + "/new")
    case "lstat":
        check(libc.syscall(SYS_lstat, p, buf))
    case "name_to_handle_at":
        # struct file_handle of MAX_HANDLE_SZ bytes
        struct.pack_into("I", buf, 0, MAX_HANDLE_SZ)
        check(
            libc.syscall(
                SYS_name_to_handle_at,
                AT_FDCWD,
                p,
                buf,
                ctypes.byref(ctypes.c_int()),
                AT_HANDLE_FID,
            )
        )
    case "name_to_handle_at-size":
        # struct file_handle of 0 bytes
        struct.pack_into("I", buf, 0, 0)
        check(
            libc.syscall(
                SYS_name_to_handle_at,
                AT_FDCWD,
                p,
                buf,
                ctypes.byref(ctypes.c_int()),
                AT_HANDLE_FID,
            ),
            errno.EOVERFLOW,
        )
    case "newfstatat-nofollow":
        check(libc.syscall(SYS_newfstatat, AT_FDCWD, p, buf, AT_SYMLINK_NOFOLLOW))
    case "open_tree":
        # Without OPEN_TREE_CLONE, which needs CAP_SYS_ADMIN
        check(libc.syscall(SYS_open_tree, AT_FDCWD, p, os.O_CLOEXEC))
    case "openat2":
        # struct open_how: flags, mode, resolve
        how = struct.pack("QQQ", os.O_WRONLY | os.O_CREAT, 0o644, 0)
        check(libc.syscall(SYS_openat2, AT_FDCWD, p, how, ctypes.c_size_t(len(how))))
    case "pidns-fork":
        # Python spawns a shell as the first process of a new PID namespace, and only the shell sees its child
        # by a PID of that namespace; the child makes a directory relative to its inherited working directory
        os.chdir(path)
        os.unshare(os.CLONE_NEWPID)
        subprocess.run(["sh", "-c", "mkdir rel && rmdir rel"], check=True)
    case "pivot-root":
        # The process pivots into the directory bound onto itself, then makes a directory and executes a program
        # inside it by absolute paths
        pivot_into_path()
        os.mkdir("/sub/new")
        os.rmdir("/sub/new")
        os.execv("/true", ["/true"])
    case "pivot-root-created":
        # The process makes the directory, copies into it the program `true` of its parent directory, pivots into it
        # bound onto itself, then executes the program
        os.mkdir(path)
        shutil.copy(os.path.join(os.path.dirname(path), "true"), path)
        pivot_into_path()
        os.execv("/true", ["/true"])
    case "pivot-root-chroot":
        # The process pivots into the directory bound onto itself with the host's /usr bound inside, takes its
        # working directory as root, then executes a program of the host by absolute path
        os.unshare(os.CLONE_NEWNS)
        check(libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None))
        check(libc.mount(p, p, None, MS_BIND, None))
        check(libc.mount(b"/usr", p + b"/usr", None, MS_BIND | MS_REC, None))
        os.chdir(path)
        check(libc.syscall(SYS_pivot_root, b".", b"old"))
        os.chroot(".")
        check(libc.umount2(b"old", MNT_DETACH))
        os.execv("/usr/bin/true", ["true"])
    case "readlink":
        check(libc.syscall(SYS_readlink, p, buf, len(buf)))
    case "readlink-file":
        check(libc.syscall(SYS_readlink, p, buf, len(buf)), errno.EINVAL)
    case "readlinkat":
        check(libc.syscall(SYS_readlinkat, AT_FDCWD, p, buf, len(buf)))
    case "removexattrat":
        check(
            libc.syscall(SYS_removexattrat, AT_FDCWD, p, 0, b"user.absent"),
            errno.ENODATA,
        )
    case "rename-exchange":
        # The process creates a file next to the path, then exchanges them
        new = path + ".new"
        open(new, "x").close()
        check(libc.renameat2(AT_FDCWD, new.encode(), AT_FDCWD, p, RENAME_EXCHANGE))
    case "setns-mnt":
        # The process joins its own mount namespace from a root and working directory in the directory, which moves
        # both to the namespace root, then makes directories inside it by absolute path and relative to `/`
        ns = os.open("/proc/self/ns/mnt", os.O_RDONLY)
        os.chdir(path)
        os.chroot(path)
        os.setns(ns, os.CLONE_NEWNS)
        for new in (path + "/abs", path.removeprefix("/") + "/rel"):
            os.mkdir(new)
            os.rmdir(new)
    case "setxattrat":
        value = ctypes.create_string_buffer(b"value")
        # struct xattr_args: value pointer, size, flags
        args = struct.pack("QII", ctypes.addressof(value), len(value.value), 0)
        check(
            libc.syscall(
                SYS_setxattrat,
                AT_FDCWD,
                p,
                0,
                b"user.test",
                args,
                ctypes.c_size_t(len(args)),
            )
        )
    case "statfs":
        check(libc.syscall(SYS_statfs, p, buf))
    case "statx":
        check(libc.syscall(SYS_statx, AT_FDCWD, p, 0, STATX_BASIC_STATS, buf))
    case "thread-exec":
        # A thread other than the process leader executes the program
        thread = threading.Thread(target=os.execv, args=(path, [path]))
        thread.start()
        thread.join()
        sys.exit(1)
    case _:
        raise ValueError(kind)
