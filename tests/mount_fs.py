"""Create directories, mount a filesystem with options through `mount` or the new mount API, list and unmount it,
then remove the directories, all given as arguments."""

import ctypes
import os
import shutil
import sys

# Values from <fcntl.h> and <linux/mount.h>
AT_FDCWD = -100
FSCONFIG_CMD_CREATE = 6
FSCONFIG_SET_FLAG = 0
FSCONFIG_SET_STRING = 1
MNT_DETACH = 2
MOVE_MOUNT_F_EMPTY_PATH = 4
# x86_64 syscall numbers
SYS_fsconfig = 431
SYS_fsmount = 432
SYS_fsopen = 430
SYS_move_mount = 429

api, fstype, source, options, target, *dirs = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)


def check(ret):
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


def fsconfig(fs_fd, cmd, key=None, value=None):
    check(libc.syscall(SYS_fsconfig, fs_fd, cmd, key, value, 0))


for d in dirs:
    os.mkdir(d)
if api == "mount":
    check(
        libc.mount(
            source.encode(), target.encode(), fstype.encode(), 0, options.encode()
        )
    )
elif api == "fsconfig":
    fs_fd = check(libc.syscall(SYS_fsopen, fstype.encode(), 0))
    fsconfig(fs_fd, FSCONFIG_SET_STRING, b"source", source.encode())
    for option in options.split(","):
        key, sep, value = option.partition("=")
        if sep:
            fsconfig(fs_fd, FSCONFIG_SET_STRING, key.encode(), value.encode())
        else:
            fsconfig(fs_fd, FSCONFIG_SET_FLAG, key.encode())
    fsconfig(fs_fd, FSCONFIG_CMD_CREATE)
    mnt_fd = check(libc.syscall(SYS_fsmount, fs_fd, 0, 0))
    check(
        libc.syscall(
            SYS_move_mount,
            mnt_fd,
            b"",
            AT_FDCWD,
            target.encode(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    )
else:
    raise ValueError(api)
os.listdir(target)
check(libc.umount2(target.encode(), MNT_DETACH))
for d in dirs:
    shutil.rmtree(d)
