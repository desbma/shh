# Changelog

## v2026.12.27

This release is a large one, by far the biggest yet, bringing many correctness fixes.

A large part of the work went into reducing false positives: systemd hardening options that are wrongly enabled, and could break the service at runtime. This was done with the help of coding agents: identifying options that are incorrectly modeled, syscalls that are missing, or that have their arguments incorrectly handled, then reproducing the issue with a failing profile-harden-run cycle test, fixing the root cause, reviewing the code and repeating this loop for each found issue.

Many service configurations that were previously unsupported or only partially supported are now fully working: forking service types, multiple `ExecStart*`/`ExecStop*`/`ExecReload` commands, mix of `+` prefixed privileged commands and sandboxed ones, setuid or setcap binaries, Podman Quadlet containers, etc.

The result is that SHH is much more reliable, as generated options should be considerably less likely to break services at runtime, including in rare unusual conditions, or for very complex services. If you had previously added hardening options with SHH, it is highly recommended to regenerate option sets with the new version (passing `--refresh` to the `start-profile` invocation).

Some effort also went into ensuring the syscall, option effect and program action internal code models are cleanly separated, to allow safer future evolutions, and easier code maintenance.

Future releases will focus more on reducing false negatives instead, so options are enabled in more cases where it is safe to do so.

### <!-- 01 -->💡 Features

- Rewrite systemd unit config parser to match systemd behavior ([3e7662c](https://github.com/desbma/shh/commit/3e7662c1a932ee805f96a4c11b6568f2a71e2252) by desbma)
- Generate address family list at build time ([cf930c5](https://github.com/desbma/shh/commit/cf930c559479a2579605a8b0d9e82c5dac283991) by desbma)
- Handle 18 more fs syscalls and track path removals ([fa196b5](https://github.com/desbma/shh/commit/fa196b59da687bbba5cc5ba0b499e70c54ec8edc) by desbma)
- 4 new symlinks syscalls + improve symlink following model ([3876286](https://github.com/desbma/shh/commit/38762862755c2ab2d24ce9fb4fef5c83d31f1538) by desbma)
- Track hard link source paths ([3b2b24c](https://github.com/desbma/shh/commit/3b2b24c5f1f1429578169d28bd2762a86899f12d) by desbma)
- Track same mount constraints for hard links and renames ([a826f7c](https://github.com/desbma/shh/commit/a826f7c789630fbcccb86250bbefbf15851ac1f5) by desbma)
- Handle creat and openat2 syscalls ([b550c89](https://github.com/desbma/shh/commit/b550c8972bde74e7080f11d0ffe32f14056202f1) by desbma)
- Handle O_TMPFILE ([15cb245](https://github.com/desbma/shh/commit/15cb245e5041cd4dac92c15ced25517dbdbeccc7) by desbma)
- More "successful errno" handling ([c10d8f2](https://github.com/desbma/shh/commit/c10d8f2c74d5a264aaf41028c18b89591993cbb8) by desbma)
- ENOENT special handling ([57f5f7d](https://github.com/desbma/shh/commit/57f5f7d2a8b78bf8d56d10f0dff234efd5f41ecd) by desbma)
- Handle ENODATA errors ([33c85f4](https://github.com/desbma/shh/commit/33c85f47075602f860788bf491daf367af4cd5e5) by desbma)
- Handle setxattrat and removexattrat syscalls ([ec19009](https://github.com/desbma/shh/commit/ec190091d744491491cc778aafc3774df07275d8) by desbma)
- Handle more syscalls generating fs reads ([1e342b9](https://github.com/desbma/shh/commit/1e342b9930db75e4bf5eafa7ee953d987bfc06e5) by desbma)
- Handle file_setattr syscall ([1bfac6a](https://github.com/desbma/shh/commit/1bfac6a7e9e71e8791dad703a0822938b2c8b702) by desbma)
- Track more writes through fd and ioctl ([a33c4ba](https://github.com/desbma/shh/commit/a33c4ba24ac701499c09612c55c56f1e4e41113a) by desbma)
- Handle 32-bit ABI syscalls ([1869b55](https://github.com/desbma/shh/commit/1869b55634d8da623ab983bef3693faccf1476e0) by desbma)
- Handle openat2 resolve flags ([42418d4](https://github.com/desbma/shh/commit/42418d40e88895517d24b725c7496834711f6b54) by desbma)
- Resolve symlinked paths mounted by systemd options ([1384541](https://github.com/desbma/shh/commit/13845414d07b595ac8f3a3300b193afb4ec479ed) by desbma)
- Support release notes in release script ([b6c1429](https://github.com/desbma/shh/commit/b6c1429626bbb2918e4a84a4393325aecde1efb8) by desbma)
- Better timer/alarm syscall coverage ([71f66bd](https://github.com/desbma/shh/commit/71f66bdc28f634bd7e8239fff780ccbbeb166905) by desbma)
- Handle shmat syscall ([aaefbf3](https://github.com/desbma/shh/commit/aaefbf3d42d084fe7c162a47961ae074132a5ed7) by desbma)
- Handle sendmsg and recvmsg syscalls ([a711446](https://github.com/desbma/shh/commit/a711446fc95230fa64343b26fd4957659ad9d546) by desbma)
- Handle truncated mmsghdr arrays in network activity tracking ([1706979](https://github.com/desbma/shh/commit/1706979c6f9de17b6c571729d9de02cf8ff4c9b4) by desbma)
- strace: Parse socket addresses metadata ([dd34d35](https://github.com/desbma/shh/commit/dd34d3591ce85148601232b7700b8c88b49dcf8f) by desbma)
- Track receives from unnamed socket peers ([653bd48](https://github.com/desbma/shh/commit/653bd4831b0e296dc305473d10c928ce9d7aa5b5) by desbma)
- Track accepted socket peers from strace metadata ([d5f6369](https://github.com/desbma/shh/commit/d5f63695f6049f54584836877dc8f2efb5c877c1) by desbma)
- Track socket fd duplication via dup/fcntl/fork ([8895cb6](https://github.com/desbma/shh/commit/8895cb61907a3147871cd2492a3a511ea1bbc8ba) by desbma)
- Track sockets passed via SCM_RIGHTS and pidfd_getfd ([8a08c9f](https://github.com/desbma/shh/commit/8a08c9fe441f9b91c021795979de9c3ace455a2b) by desbma)
- More kill/signals syscalls handling ([ac59df1](https://github.com/desbma/shh/commit/ac59df168b1ad4f64d99b1b37a7855a0fa1e1800) by desbma)
- Track clock changes via ioctl ([5adbe37](https://github.com/desbma/shh/commit/5adbe373b701d67fa575314f108894799748c64f) by desbma)
- Handle KDSIGACCEPT ioctl ([8ea83cb](https://github.com/desbma/shh/commit/8ea83cb4aed45580b23a8b85bbc61810044825db) by desbma)
- Track virtual console control ioctls ([6c45331](https://github.com/desbma/shh/commit/6c45331d439e0f3ad68ce25e1c708e8ff022d588) by desbma)
- Track clock control file writes and ioctl requests ([377526f](https://github.com/desbma/shh/commit/377526f73f2f551128ad0228cfb109b816f7d182) by desbma)
- Track actions across service commands ([4e6f440](https://github.com/desbma/shh/commit/4e6f4403722975ef6879163080ab7033c3430688) by desbma)
- Remove unneeded path env var probe ([1b3a917](https://github.com/desbma/shh/commit/1b3a9170e059cbf0df4d689f52171d0b066dab40) by desbma)
- Distinguish special file writes and attribute changes in path actions ([f6a0658](https://github.com/desbma/shh/commit/f6a06585fe03b14641dffbbd20b55c96ac257c0f) by desbma)
- Track executable memory permission changes separately ([c1ce9aa](https://github.com/desbma/shh/commit/c1ce9aafc10631372a0bae0592f0cf194ced6deb) by desbma)
- Properly handle binding to port 0 ([41cbb59](https://github.com/desbma/shh/commit/41cbb5988770cd3ade8cc8d0242d8829808436ec) by desbma)
- Properly handle path exceptions on entries missing at service start ([008d7c0](https://github.com/desbma/shh/commit/008d7c04faa0edc77fc32d2cc1c94aade7065807) by desbma)
- Track uds binds separately from file creation ([4fd7234](https://github.com/desbma/shh/commit/4fd72340a5c65fe27fd2cdcf921d0b989d6c02b7) by desbma)
- Require systemd version 252 or newer ([b52f5cd](https://github.com/desbma/shh/commit/b52f5cdaa9152eea366ccf4f6f8c92ec75c9bc31) by desbma)
- Track path accesses for mount and related syscalls ([437263f](https://github.com/desbma/shh/commit/437263f6aeb6fff9e938f5c62abcac233a9961fd) by desbma)
- Track process root and working directories separately ([84ae771](https://github.com/desbma/shh/commit/84ae771ddf20d75e99af82d3edd38458b351455b) by desbma)
- Track process exit/exec for shared process state ([f57b165](https://github.com/desbma/shh/commit/f57b16569271e992bd18ef0e69f2c74c83e2e0b9) by desbma)
- Track execve calls from process threads ([99ca284](https://github.com/desbma/shh/commit/99ca2840df845c9bbbe2381ae46efeb259780e72) by desbma)
- Strace PID namespace translations ([b95dfd1](https://github.com/desbma/shh/commit/b95dfd1de10a7278a512be27fa95879bb39cca5e) by desbma)
- Fully handle pivot_root ([e25f61e](https://github.com/desbma/shh/commit/e25f61eb5a430a70bb848f33c27746ad2baabed2) by desbma)
- Track device paths in mount syscalls ([c4623bc](https://github.com/desbma/shh/commit/c4623bce580cd4b6589bf6b2fa74ee9198ff8ff8) by desbma)
- Track paths in mount options ([f6f8475](https://github.com/desbma/shh/commit/f6f8475fec7ffecbb968543fe3d7eb68cefdb062) by desbma)
- Leaf link stat handling ([8856ed1](https://github.com/desbma/shh/commit/8856ed11e804683503b3cb1a813e6437e249ba52) by desbma)
- Handle NoExecPaths exceptions for created executables ([42ddbe5](https://github.com/desbma/shh/commit/42ddbe5621857c651216d51b3f05fbda83883831) by desbma)
- Track initial working directory ([312073a](https://github.com/desbma/shh/commit/312073a02fc447a705db37396c8396f933f5f5e2) by desbma)
- Handle new mount syscalls ([b73de01](https://github.com/desbma/shh/commit/b73de01de582c0525812816bc0a9eea7073371aa) by desbma)
- Fully track scheduler policies for RestrictRealtime ([c82784a](https://github.com/desbma/shh/commit/c82784a29bcea9ad540525dbdb5dfb5ea95f262a) by desbma)
- Track shared memory huge page allocations ([d82b5d6](https://github.com/desbma/shh/commit/d82b5d6912a179246a3ac3f2275f9da22a05f440) by desbma)
- Handle compat ABI syscalls for SystemCallArchitectures ([1f4dcc2](https://github.com/desbma/shh/commit/1f4dcc24e7fc3578d838e308d1966bea8f89e16e) by desbma)
- Handle execs granting privileges ([af9dcc9](https://github.com/desbma/shh/commit/af9dcc9c21c38f1a4061a7f7e5ad32b94e7ae8cb) by desbma)
- Handle execs granting privileges in user instances ([386d555](https://github.com/desbma/shh/commit/386d555c0c31345cbaba4af8a362b04b2188224d) by desbma)
- Keep syscall names if they fail with errno!=EPERM ([c64a935](https://github.com/desbma/shh/commit/c64a9356484e174a6a18c380f752425b15469504) by desbma)
- Track user namespace joins for user instances ([e9a7a67](https://github.com/desbma/shh/commit/e9a7a676be21a566dc7e3054878cc8c679c6e47c) by desbma)
- Track root and working directory changes when joining mount namespaces ([e3d0979](https://github.com/desbma/shh/commit/e3d0979ff45d00521da4b8b3fcc2730c2a567182) by desbma)
- Track access to procfs entries of processes outside the namespace ([b214c2b](https://github.com/desbma/shh/commit/b214c2b64a7f0908fc97569907be73107c950efa) by desbma)
- Track access to traced processes through procfs and pidfds ([88d909c](https://github.com/desbma/shh/commit/88d909c2ad7fdbd7c5b436ef3f9026024cd6e8da) by desbma)
- Track process_madvise access to other processes’ memory ([c7c3c1c](https://github.com/desbma/shh/commit/c7c3c1c8381c0855c050c174d3e9b8894c42b66e) by desbma)
- Track access to other processes through perf_event_open ([d6d6d17](https://github.com/desbma/shh/commit/d6d6d17dd215f87b541d226b67a8091258829cc0) by desbma)
- Track capability requests to restrict CapabilityBoundingSet ([0d8dbb5](https://github.com/desbma/shh/commit/0d8dbb59dc83e5fd9691a8611281edd1ecdb17d2) by desbma)
- Handle /dev/ptmx pseudo-terminal allocation ([2e5f9c0](https://github.com/desbma/shh/commit/2e5f9c0df0b1e7cdc49e64ff47520e6d57798ebb) by desbma)
- Track pseudo-terminal slave paths in ioctl ([43007f9](https://github.com/desbma/shh/commit/43007f9eeafec967bb22a087d5f9414690679fb5) by desbma)
- Constrain process directory access to its procfs mount ([3f8f8ce](https://github.com/desbma/shh/commit/3f8f8ce6b9431d6f4144c7f45f7cf6d8f565838a) by desbma)
- Preserve required target paths through option resolution ([f6e0900](https://github.com/desbma/shh/commit/f6e0900d664efd182a47ce5623f220761be2392c) by desbma)
- Escape paths if needed ([87790f1](https://github.com/desbma/shh/commit/87790f1592e4a8ded148ec24454f4306ff0b8c16) by desbma)
- Track access to network namespace entries for PrivateNetwork ([04c9458](https://github.com/desbma/shh/commit/04c945857bab5282e7feb23aabc5e8f5e914c90b) by desbma)
- Handle systemd command prefixes and argv[0] when profiling services ([e47f9ad](https://github.com/desbma/shh/commit/e47f9ade4b7ec695a66fe601ae2d7ac9089664ea) by desbma)
- Handle unsandboxed systemd commands when resolving options ([4c8b3cd](https://github.com/desbma/shh/commit/4c8b3cdcdef6acaa09277576373e747cb9ad8422) by desbma)
- Parse structured strace descriptor and return metadata ([71bd332](https://github.com/desbma/shh/commit/71bd332f3a322807dbd2506e791efea5f6c9ddf6) by desbma)
- Preserve mount exceptions across unsandboxed commands ([a98944d](https://github.com/desbma/shh/commit/a98944dba9102f5308328d5559d5acb748ebb7a2) by desbma)
- Profile service reload and stop commands ([d35a848](https://github.com/desbma/shh/commit/d35a848d2bbb203eaf303f611ce36488fea0a9aa) by desbma)
- Relay signals to profiled commands and handle service stop signals ([d728e51](https://github.com/desbma/shh/commit/d728e51edba0303baf4259a660119d756481ead6) by desbma)
- Preserve forking service semantics while profiling commands ([be53ab5](https://github.com/desbma/shh/commit/be53ab55b6d55cee9ba1d44aaea16353389db4f4) by desbma)
- Deny io_uring during profiling and in generated options ([d145001](https://github.com/desbma/shh/commit/d145001eeaa35d0924d445c9c0a990ee0e2d0f88) by desbma)
- Profile forking services without PID files in a sub-control-group ([c1e4faf](https://github.com/desbma/shh/commit/c1e4faf71811edf17265b5afd2b14d975b7da6f9) by desbma)
- Pass generated options via files instead of systemd journal ([c14caa8](https://github.com/desbma/shh/commit/c14caa88af7203ffc972b5d4ef08f0120cf8c59f) by desbma)
- Validate generated options before finishing service profiles ([4e85dcb](https://github.com/desbma/shh/commit/4e85dcb0a410354712056d41b4f2e4ea8d5dd2ed) by desbma)
- Parse decimal integers above i64::MAX ([c6f6eee](https://github.com/desbma/shh/commit/c6f6eee6667b4bf81f6d9f2daf01ca66dede6bf0) by desbma)
- Prevent hangs when strace exits before opening its output pipe ([591f236](https://github.com/desbma/shh/commit/591f2369d3c98f9fdda18fdfc7a58e0e2d32a1e8) by desbma)
- Require private user namespaces in older user managers ([135414d](https://github.com/desbma/shh/commit/135414d8df85dbf12d05de555346a05ba8ea7d01) by desbma)
- Omit packaging and internal commands from generated docs and completions ([1c51246](https://github.com/desbma/shh/commit/1c5124679317b1e1d75bfd0c5933a13c4ac4e153) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Ignore not-loaded errors when resetting failed units ([2a150a3](https://github.com/desbma/shh/commit/2a150a372aa3b7a406f81d77b80a9e59a3649308) by desbma)
- Ptrace syscall typo in CAP_SYS_PTRACE handler ([9f236d9](https://github.com/desbma/shh/commit/9f236d919d927b6da2ff3f2e0584cb8c83df0410) by desbma)
- Path typo in ProtectKernelTunables option ([9e54c54](https://github.com/desbma/shh/commit/9e54c54daab3cf3ec7afed7e0cbdfc3d64f63408) by desbma)
- Path of wake_lock file incorrectly documented in man 7 capabilities ([c101356](https://github.com/desbma/shh/commit/c1013566df25a334e2f47a7e0f54245b233afbe9) by desbma)
- Preserve ro/rw when merging conflicting mounts ([ec56bd6](https://github.com/desbma/shh/commit/ec56bd62c7dc1932a5a7f74766986bb10476dbe5) by desbma)
- Uds bind path creation ([c183b36](https://github.com/desbma/shh/commit/c183b36182b2dde28d6bd01ff26d7f7c1d323c2e) by desbma)
- Missing read dependencies when creation fails ([0854ef3](https://github.com/desbma/shh/commit/0854ef376cd1edd38ac5c693e08aa74a6d8b5db9) by desbma)
- Account for host mount namespace access via fanotify and PrivateNetwork ([ae2ee86](https://github.com/desbma/shh/commit/ae2ee860b7e594bdce5f1c496e70952af59c2e77) by desbma)
- strace: Parser failures ([3d69219](https://github.com/desbma/shh/commit/3d69219d118f2d2ddb11c2eee1f33ebaacd8d7cf) by desbma)
- Writes to char devices and PrivateDevices model ([c2c5f09](https://github.com/desbma/shh/commit/c2c5f09e53c6fb817730a1cd655947abae0b6e14) by desbma)
- Rename model ([46233e1](https://github.com/desbma/shh/commit/46233e18007d1c82a761b0e7084a40331c40cc82) by desbma)
- Add same-mount constraint for more cases ([6754c5f](https://github.com/desbma/shh/commit/6754c5f064f94aa28d9c81da9381baa87e29049b) by desbma)
- Mknodat relative path handling ([4e7260a](https://github.com/desbma/shh/commit/4e7260a117c93338ab3c30944e9d7d24052f8bdd) by desbma)
- Resolve nested symlinks and .. during path walks ([031e0f2](https://github.com/desbma/shh/commit/031e0f221bac675e4beb77867c1d69c20dba7d6e) by desbma)
- Follow symlinks in uds paths ([c6bfd61](https://github.com/desbma/shh/commit/c6bfd61ac79a12364e5efc8940101ed2875110e1) by desbma)
- ProtectHome=read-only option model ([b28c76f](https://github.com/desbma/shh/commit/b28c76f329f2ddafaf3a5c34777367169384cc70) by desbma)
- Workaround systemd dropping ExecPaths (systemd/systemd#45134) ([7c014f8](https://github.com/desbma/shh/commit/7c014f8d55504cd3ff3638e82aed804d137af76a) by desbma)
- CapabilityBoundingSet for user instances ([080edb8](https://github.com/desbma/shh/commit/080edb8d2afab42cb8ac5f9eaa2013fe96b7d416) by desbma)
- Handle kernel version differences for CAP_PERFMON ([99e4a3d](https://github.com/desbma/shh/commit/99e4a3d5ff58c52e91f80333d1fe2c2851d06591) by desbma)
- User namespace joins with no_new_privs ([2bf9422](https://github.com/desbma/shh/commit/2bf94226637d2f0048b5be00002a46afd7f01859) by desbma)
- Lock profile files to avoid writer/reader race ([0c69b9f](https://github.com/desbma/shh/commit/0c69b9f212703741325790d5e8011bbc6aea59c3) by desbma)
- Fail system instance profiling when strace voids exec privileges ([5a0b2b3](https://github.com/desbma/shh/commit/5a0b2b311be023dcb7201411daee9260c9977e21) by desbma)
- Isolate profiling output by journal stream ID ([320cfb3](https://github.com/desbma/shh/commit/320cfb3f51624f249fae85496dbf5c96ce28537b) by desbma)
- Skip profile merge for service instances started before profiling ([a55a33d](https://github.com/desbma/shh/commit/a55a33df5842983f10b4d05d0031da0a9ef05366) by desbma)
- InaccessiblePaths on / ([1c834e8](https://github.com/desbma/shh/commit/1c834e832d3501cb61c5caa753011734e78ca0e7) by desbma)
- Sysfs network interface handling ([b60afcd](https://github.com/desbma/shh/commit/b60afcdf13b59e10ba8b3abccc5b999c41cb0900) by desbma)
- Flaky test under extreme load ([2285012](https://github.com/desbma/shh/commit/2285012138c7bc09f5a1e69e7ce4a742dc7a566a) by desbma)

### <!-- 04 -->📗 Documentation

- Fix nixpkgs links ([dba1e48](https://github.com/desbma/shh/commit/dba1e489ee11d3ffc7c65c731ca6e537d975dc79) by desbma)
- agents: Add architectural layer boundaries ([1100e33](https://github.com/desbma/shh/commit/1100e33c3384f16d02ae3a6ccf29c5ada059a577) by desbma)
- Add high level profiling flow diagram ([7f546d1](https://github.com/desbma/shh/commit/7f546d17626326e7ebf8763f4f68b68c4a2f68f6) by desbma)
- New logo ([3a21275](https://github.com/desbma/shh/commit/3a212757c23ae12ff7721e12c84df02b53f9924e) by desbma)
- Fix verbose comments or typos ([b57c646](https://github.com/desbma/shh/commit/b57c6461c14db25c91fc40ef7ac259169c192f14) by desbma)

### <!-- 05 -->🧪 Testing

- Fix EACCES error on systemd v260 hosts ([39cee23](https://github.com/desbma/shh/commit/39cee23a9413c0e5a5a4e51b113a452753066f7a) by desbma)
- Disable python bytecode generation ([8e75762](https://github.com/desbma/shh/commit/8e75762f7aa0de8864e30961ff6f110ce728d211) by desbma)
- Reuse profiles across systemd option combinations ([4759200](https://github.com/desbma/shh/commit/47592001288677579fefc65dd5d9fc2fcbcb2e91) by desbma)
- Set max vm cpu core count, defaulting to 16 ([69286b4](https://github.com/desbma/shh/commit/69286b4d06cb080f087d706251bfb3cafd1ae798) by desbma)
- Split large systemd-run tests for faster parallel runs ([a5db555](https://github.com/desbma/shh/commit/a5db55579ba35fed2b108b6241b787d8f78dfd82) by desbma)
- Trim sleep delay ([9b83a62](https://github.com/desbma/shh/commit/9b83a627e857867142a7784f20d9754fa5d4ddde) by desbma)
- Skip environment-dependent assertions on unsupported systems ([da22900](https://github.com/desbma/shh/commit/da22900c66b4efe9e61a3056cd8a39d19bda2f9a) by desbma)
- Make missing test env errors explicit ([229b333](https://github.com/desbma/shh/commit/229b333381db1233c257ae055d149a8c184d5c56) by desbma)
- Support testing with Debian sid and document support systemd up to 263 ([48b5534](https://github.com/desbma/shh/commit/48b5534277a9a6317c60543f7a046cdc61dd59a6) by desbma)
- Remove gimp test and fix systemctl one ([3f481bb](https://github.com/desbma/shh/commit/3f481bbd6ec9ba41fd1e1a2f9ff50a7f28d929d9) by desbma)

### <!-- 06 -->🚜 Refactor

- Use phf hashmap for main syscall table ([f7e9e5f](https://github.com/desbma/shh/commit/f7e9e5f85d9987744e3d37cc455df49a0f147e13) by desbma)
- test: Remove magic numbers + share python code ([9e5e4c4](https://github.com/desbma/shh/commit/9e5e4c4f283c69849be3a0da93f409f3ee07d918) by desbma)
- Split big summarize files ([216ef0b](https://github.com/desbma/shh/commit/216ef0b8373f99a87949d85e64af922560050443) by desbma)
- Move socket family and protocol types into summarize ([5c0a665](https://github.com/desbma/shh/commit/5c0a665046bbf457146841005b2002597fb698f0) by desbma)
- Unreachable unwrap cleanups ([5290e68](https://github.com/desbma/shh/commit/5290e68049b8544efbe7ba6ddac450ca8aa360e1) by desbma)
- Move option path merging and compatibility checks into options module ([4f1797a](https://github.com/desbma/shh/commit/4f1797a6aace5e9af9494bb9798522c12e1ccf51) by desbma)
- Separate mount effects from path descriptions ([577bf93](https://github.com/desbma/shh/commit/577bf93c3f37209cb3e17cf3f1d1eb22c23ebc76) by desbma)
- Move syscall retention from parser to summarize pipeline ([a4254ac](https://github.com/desbma/shh/commit/a4254ac8075c73002392e29c9c452704afbfc0e7) by desbma)
- Separate network activity details from denial set specifiers ([e57037f](https://github.com/desbma/shh/commit/e57037f637cd1b08709cffafefbbb2b3aa2c89e2) by desbma)
- Simplify handler tests ([4f8f5d4](https://github.com/desbma/shh/commit/4f8f5d415f2ad04a374976c94ab3963efb016bce) by desbma)
- Remove obsolete container workaround ([e913b37](https://github.com/desbma/shh/commit/e913b372891d72e7489c01dc65a8081dce801136) by desbma)

### <!-- 08 -->🏗  Build <!-- rumdl-disable-line MD064 -->

- Optimize test profile ([640435d](https://github.com/desbma/shh/commit/640435d763dfa44b0741e2a543f02760e2d29c6a) by desbma)

### <!-- 09 -->🤖 Continuous integration

- Update audit action ([6913250](https://github.com/desbma/shh/commit/691325060e21d10c6a468ba98c2ece4959babf17) by desbma)
- Pin gh actions versions with hash ([d94ef66](https://github.com/desbma/shh/commit/d94ef66da99cba998999b4613ae1a3203533fb42) by desbma)
- Update actions ([b71e179](https://github.com/desbma/shh/commit/b71e179bd9713a269e4550109bab48f3861afc96) by desbma)
- Update actions versions ([a5c735a](https://github.com/desbma/shh/commit/a5c735a9c208071e46d06066c03685a74c1d4b0f) by desbma)
- Apt-update ([a461683](https://github.com/desbma/shh/commit/a461683de989f779308966e015a84ea6dfdc4b6d) by desbma)
- Remove now obsolete systemd version check ([8adfc13](https://github.com/desbma/shh/commit/8adfc133b6b39334aa74ce6bbe60d8e8731dcbea) by desbma)
- Cache trixie vm env ([7b26b6d](https://github.com/desbma/shh/commit/7b26b6da49b3709ddd49843029e90d9443f04ae4) by desbma)
- Update actions ([f5772d6](https://github.com/desbma/shh/commit/f5772d698c8c53887ac0610620b0b5089fd59410) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Update dependencies ([610116f](https://github.com/desbma/shh/commit/610116f49607413206ee8f23f9b414c46d628594) by desbma)
- Remove pre-commit hooks ([ac94cb3](https://github.com/desbma/shh/commit/ac94cb386f1e8fa96c42251fb0982a3e7a5574b7) by desbma)
- Update AGENTS.md ([ba459a2](https://github.com/desbma/shh/commit/ba459a27bc44c2bff0c5f126b14f8957823c274e) by desbma)
- Update dependencies ([b008d6e](https://github.com/desbma/shh/commit/b008d6e230c6ae3f66bc4a258647a31d4e32a824) by desbma)
- Update lints ([97856fb](https://github.com/desbma/shh/commit/97856fbbf80bd4f87ba64f2e8f6be3bfea02e86b) by desbma)
- Update dependencies ([0e88b27](https://github.com/desbma/shh/commit/0e88b2746d2fe68ba57beea83a073a8fd60cc210) by desbma)
- Update AGENTS.md ([346688c](https://github.com/desbma/shh/commit/346688c719112341f615cd95b286db8068cd7f42) by desbma)
- Update dependencies ([30e9f38](https://github.com/desbma/shh/commit/30e9f3884aa9e8076eb4f681d44be7649c7c1f1d) by desbma)
- Update lints ([d1af364](https://github.com/desbma/shh/commit/d1af364127231983c546a4f301436bfb4d77d934) by desbma)
- Update release script ([5fa7089](https://github.com/desbma/shh/commit/5fa7089808d23d08a1bb9b11ac52975bfa0422f1) by desbma)
- Update msrv ([a08811c](https://github.com/desbma/shh/commit/a08811c22de470a2e544cd2d817867e259fa2331) by desbma)
- Noun docstring ([cd64027](https://github.com/desbma/shh/commit/cd6402779d71651136d82fc07690256cbe3398dc) by desbma)
- Replace chrono with jiff ([c905c65](https://github.com/desbma/shh/commit/c905c651d69b14c92a33048f1cc1147742f6059c) by desbma)
- Sort symbols ([f6e1cb9](https://github.com/desbma/shh/commit/f6e1cb92853f4616868a30ba4d87a0eaef707e56) by desbma)
- Update dependencies ([876f94d](https://github.com/desbma/shh/commit/876f94dfceb7d0db21e2c8158367236619e3cc7b) by desbma)
- Update AGENTS.md ([a76271c](https://github.com/desbma/shh/commit/a76271c9cf67956d7f5326b733acee4da8d3ec76) by desbma)
- Update lints ([635543b](https://github.com/desbma/shh/commit/635543b712475b1913f17fbcb1ec905a201960da) by desbma)
- Update dependencies ([09eef11](https://github.com/desbma/shh/commit/09eef11e95a1ab99410e4efa69fb293261857216) by desbma)
- Update lints ([a635e26](https://github.com/desbma/shh/commit/a635e26f7d5fc8446f592f8894352dfb913110fb) by desbma)
- Update changelog template ([edbca6c](https://github.com/desbma/shh/commit/edbca6c897bf40f0e0979db41db6d057a7100a73) by desbma)

---

## v2026.3.8

### <!-- 01 -->💡 Features

- Refactor man page & shell completions generation ([78f4a85](https://github.com/desbma/shh/commit/78f4a855b3c6b5d2479dae9236521ab48bc6edda) by desbma)
- Simplify journalctl output parsing ([399e226](https://github.com/desbma/shh/commit/399e226cf8637e9731e520ee9b135798c0430ef9) by desbma)
- Add special handling for syscall classes on divergent code paths ([7afe636](https://github.com/desbma/shh/commit/7afe6369db9bfcdd75306665834d98b321be542d) by desbma)
- Improve option result parsing from journald, add unique id ([7067b61](https://github.com/desbma/shh/commit/7067b61803dca1175e4fd1f6e5f880faf644374f) by desbma)
- Properly handle restarted syscalls ([392608e](https://github.com/desbma/shh/commit/392608ee2a46d505ee3acabe4e2923cdc5d91f12) by desbma)
- Revamp per process fd tracking ([c2b5820](https://github.com/desbma/shh/commit/c2b5820fa13c7a7705dc95ea62ba1857bdde02c6) by desbma)
- Improve dual stack socket handling ([3c7d482](https://github.com/desbma/shh/commit/3c7d482228ef11a7d76268967c3da31dd4f08a50) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Possible incomplete resolved options output ([d00301e](https://github.com/desbma/shh/commit/d00301e27668c911840474188331046795faff72) by desbma)
- Reset restart count in finish-profile ([a04c891](https://github.com/desbma/shh/commit/a04c891537af21fdb97c15fadd74f60c5cf84ddc) by desbma)
- Dual stack socket bind ([20438e4](https://github.com/desbma/shh/commit/20438e490b6afc764f6c33b46cfd164a2678a8c0) by desbma)
- Test-env/run breaking terminal ([f918910](https://github.com/desbma/shh/commit/f9189109165c430ce9eacca1727e227e903375a8) by desbma)
- Test-env/run breaking terminal, the return ([3bd4ba8](https://github.com/desbma/shh/commit/3bd4ba88c2ecad13c3d251a82128260b59dff7b1) by desbma)
- Possible truncated option output for debug builds ([4f66e0e](https://github.com/desbma/shh/commit/4f66e0ef7b5f435859e666cb7c528b9f584ea08a) by desbma)
- Syscall return code misuse corner cases ([4d5446a](https://github.com/desbma/shh/commit/4d5446aee5e3737942e6b65183fe8eb49bc06441) by desbma)
- Improve handling of bind on unspecified address ([4229989](https://github.com/desbma/shh/commit/4229989f6c4e86213954708c1900d583ac39bdb9) by desbma)
- Possible journacltl log overlap in generated options output ([3b4a4ca](https://github.com/desbma/shh/commit/3b4a4ca6f96f75d9a5f0e008b9e67aef4f8a7574) by desbma)

### <!-- 03 -->🏃 Performance

- Add syscall name bench ([e3a1bdc](https://github.com/desbma/shh/commit/e3a1bdccb15e6c3fb887582f5131dbfa8a1b1343) by desbma)
- Use EcoString for syscall name (20-25% faster in micro bench) ([358ec2d](https://github.com/desbma/shh/commit/358ec2d9eec81a09a70e432b7dd7624a1c65fdaa) by desbma)
- Add i128/i64 bench ([733eb2d](https://github.com/desbma/shh/commit/733eb2d4aa4bd4f805d39307395524fa59f5908e) by desbma)
- Get rid of i128 ([426640f](https://github.com/desbma/shh/commit/426640f5a5432db336093b161e222ffe4c815899) by desbma)
- Only parse full syscalls if we need to (>35% speedup) ([ab8d0d7](https://github.com/desbma/shh/commit/ab8d0d750c6e78117a7f7e74f7c6771e5336cdb9) by desbma)

### <!-- 05 -->🧪 Testing

- Run integration tests via systemd-vmspawn ([ae10a84](https://github.com/desbma/shh/commit/ae10a84afab06df0d67f54f17c17bf4be96006d3) by desbma)
- Add CACHEDIR.TAG to default target dir ([214ac02](https://github.com/desbma/shh/commit/214ac024f74458a4b9d2fcfd8334ba52c116fccc) by desbma)
- Fix outdated second snapshots ([162c5da](https://github.com/desbma/shh/commit/162c5da14587fb7511178f3a00f9ca7a16696084) by desbma)
- Full hardening workflow for caddy ([7d86a22](https://github.com/desbma/shh/commit/7d86a22fb525fc300d81bed5f42a3af5f03a8b7b) by desbma)
- Simplify & format test-all script ([d4e81dd](https://github.com/desbma/shh/commit/d4e81dd4383b82a3dba2cc9a1af372768c7f8e5f) by desbma)
- Use systemctl wait loop to avoid flakiness ([0adaa93](https://github.com/desbma/shh/commit/0adaa93dfed0ade79a47f7f12f7b25e81329c97c) by desbma)
- test-env/setup: Fix machine name clash ([76f1c34](https://github.com/desbma/shh/commit/76f1c34501caea00f3168438e7b1c557b9497b11) by desbma)
- Add stress test script ([a12fd98](https://github.com/desbma/shh/commit/a12fd98d53a4d1783d3dccd00cf385a0eabe68ac) by desbma)
- Simplify test scripts now that they handle concurrent tests ([e47baeb](https://github.com/desbma/shh/commit/e47baeb95078471cc436d9ab9ece0cb424c8e9c4) by desbma)
- Refactor logging for e2e test ([c5b8e70](https://github.com/desbma/shh/commit/c5b8e70a709fb0b0f186cea95dc074c652053ce1) by desbma)
- Disable journald rate limit in test VM ([b24792a](https://github.com/desbma/shh/commit/b24792a37bd3883fe349c042118d1067844204ab) by desbma)
- Auto stop gimp to make test more robust ([88e7d85](https://github.com/desbma/shh/commit/88e7d856954a6dc64b55ed06d88963d609391e3b) by desbma)
- Tweak stress test core count ([e660e5a](https://github.com/desbma/shh/commit/e660e5a443a4316e4f2b91de600a9d78d674eec7) by desbma)
- Unit@param.service end to end test ([380978c](https://github.com/desbma/shh/commit/380978c3da09fe3caf81a0ede0a1078eb547bb04) by desbma)

### <!-- 06 -->🚜 Refactor

- Reduce syscall handler boilerplate ([e639d99](https://github.com/desbma/shh/commit/e639d994c57f43d131c6e20b074762d0cf933749) by desbma)
- Factorize fd path resolution + add tests ([1b42276](https://github.com/desbma/shh/commit/1b422769cdaaa72f7c2d0dffb2439c0cf708d61c) by desbma)
- Untangle resolver ([c8f9483](https://github.com/desbma/shh/commit/c8f9483b8c3c1f30bbe162d63ad4c1fe89ace408) by desbma)
- Add macros to simplify handler code ([9288d7a](https://github.com/desbma/shh/commit/9288d7a2a741f299d854540b128d6cc96d131ed3) by desbma)

### <!-- 09 -->🤖 Continuous integration

- Remove unneeded permission for cargo audit ([a38a1bc](https://github.com/desbma/shh/commit/a38a1bc6f54f9c98ee43f7a82c91da0a1bf4909e) by desbma)
- Add msrv check ([269d592](https://github.com/desbma/shh/commit/269d5920f6579c94a91933b1881bb8f046ca8e48) by desbma)
- Run clippy on all targets, including tests ([d9a84a9](https://github.com/desbma/shh/commit/d9a84a990003e9de44a2610677b0b3701a5b044d) by desbma)
- Update actions versions ([e8c2957](https://github.com/desbma/shh/commit/e8c2957cb0550856538a34667c6c50020cad5e8a) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Comment typo ([4d8aa8f](https://github.com/desbma/shh/commit/4d8aa8fcf993c7f8fc67cac05461e024a067726e) by desbma)
- Update AGENTS.md ([8051c61](https://github.com/desbma/shh/commit/8051c61a9be852e25e02be934cd6afebc3457371) by desbma)
- Ignore insta .snap.new files ([1ff7180](https://github.com/desbma/shh/commit/1ff7180a50660ae9b82353a5805e9ed2e318e442) by desbma)
- Ignore claude files ([4532bf4](https://github.com/desbma/shh/commit/4532bf4cc01bab107830f9496fadf2561828bfbc) by desbma)
- Update dependencies ([7703123](https://github.com/desbma/shh/commit/7703123b0b8479f2ac2b5f11408e078cdb69b622) by desbma)
- Fix const_gen lint ([c4a02eb](https://github.com/desbma/shh/commit/c4a02eb0e5d9ca8ab54ae86dec4396e455d7d25e) by desbma)
- Update release script ([c2b0833](https://github.com/desbma/shh/commit/c2b08338ee3ac4178497de9093a51f5a6a5ff918) by desbma)

---

## v2026.1.27

### <!-- 01 -->💡 Features

- More accurate handling of ProtectClock ([b6c80ad](https://github.com/desbma/shh/commit/b6c80ada564776985706cffd8b19e9424254fb9a) by desbma)
- Support opt-in debug logs for release builds ([811ce9e](https://github.com/desbma/shh/commit/811ce9e3cdae06efc887489880d8a4df5de039cc) by desbma)
- Experimental support for service generated from .container templates ([804a09a](https://github.com/desbma/shh/commit/804a09a5ea34c7133396899e4efbfb180c2a2c34) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Ignore open*/socket syscall return value when they fail ([f4b7997](https://github.com/desbma/shh/commit/f4b7997717f05e2855e0542a8676ac4d3b5ad256) by desbma)
- Ignore bincode audit warning for now ([fd6fbba](https://github.com/desbma/shh/commit/fd6fbba3076f0a6a26785de8d7d67ba3bead9e83) by desbma)
- Remove reverse log fetching, unneeded now that we use cursors ([9133c4c](https://github.com/desbma/shh/commit/9133c4ce12f46996ef391fc3907a180fa8219d35) by desbma)
- Hide journalctl output when getting cursor ([95e322e](https://github.com/desbma/shh/commit/95e322ec96365d742f89af56605a126a6aab8548) by desbma)
- README: Double title ([c4e0835](https://github.com/desbma/shh/commit/c4e083544bce3186251ac307473e295d61f8e18d) by desbma)

### <!-- 04 -->📗 Documentation

- Add logo ([f328d34](https://github.com/desbma/shh/commit/f328d34200dfbc7ef37fc314a4012090ca001232) by desbma)
- Add preview logo ([f582d25](https://github.com/desbma/shh/commit/f582d259ae2e691f0e2f2ce9a4e34d175ea118ab) by desbma)
- README: Fix install instructions from crates.io ([c81c513](https://github.com/desbma/shh/commit/c81c5136c8acb8c2f960c3766a069bb25a070c35) by desbma)

### <!-- 05 -->🧪 Testing

- Add ignore reason ([1c8e1c4](https://github.com/desbma/shh/commit/1c8e1c43700f9ef9c2f40b196012c4a48e6bd5a5) by desbma)
- Add opt-in gimp integration test ([442fcee](https://github.com/desbma/shh/commit/442fcee85c2eb1cd83a9b1e78af91d9dd6b228c1) by desbma)
- Fix integration tests with Python 3.14 ([a8b680f](https://github.com/desbma/shh/commit/a8b680f6281ec932e8e9b6501c012d00c37224a6) by desbma)

### <!-- 06 -->🚜 Refactor

- Simplify path lists only once ([75cb380](https://github.com/desbma/shh/commit/75cb3805fb49c6a5addf153f120103e7a9f886fa) by desbma)
- Factorize some option exception logic ([55da9fe](https://github.com/desbma/shh/commit/55da9fe44be866c992b37089b1475294421b89ca) by desbma)
- Simplify option definition ([628482f](https://github.com/desbma/shh/commit/628482f07a203571a6bf220193206d455e64f6d4) by desbma)
- Make OptionUpdater a trait ([01808da](https://github.com/desbma/shh/commit/01808da02861d61d2691a04d1b17011aad36c31f) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Fix cargo_bin deprecated use ([0f7d572](https://github.com/desbma/shh/commit/0f7d572ffdc9aa9e0ab9af2f418613b07abcec9b) by desbma)
- Replace bincode by postcard ([5b9af19](https://github.com/desbma/shh/commit/5b9af19c4f379eb9ebeda9d3bc4d8eeae33e097d) by desbma)
- Add AGENTS.md ([e56b8b8](https://github.com/desbma/shh/commit/e56b8b8f5f8eb7cafb4b7fa82c732fff481c8f66) by desbma)
- Update dependencies ([68ee2da](https://github.com/desbma/shh/commit/68ee2da07b23f08b6024ea6ee3e3d931db8eb30f) by desbma)

---

## v2025.11.3

### <!-- 01 -->💡 Features

- Use 'systemctl cat' to get unit config ([2ed0c51](https://github.com/desbma/shh/commit/2ed0c519b7dd02f762fa275c134cdbeb8469ea1c) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Type=oneshot units triggering strace named pipe collision ([41bdaea](https://github.com/desbma/shh/commit/41bdaea500dc8f7d25599639ee028542689d9c01) by desbma)
- Fstat on unknown fd ([f3c935e](https://github.com/desbma/shh/commit/f3c935efd977fac6e651c9f7179c10cb4c70faf2) by desbma)
- CapabilityBoundingSet requires unprivileged_userns_clone for user instance ([56380e8](https://github.com/desbma/shh/commit/56380e8d28aaca4610e398048162a717eb341835) by desbma)
- Fix possible panic when updating some effects ([182a17a](https://github.com/desbma/shh/commit/182a17acf43e546fbc2cc5582365428bd1c795d2) by desbma)
- MemoryDenyWriteExecute=true not compatible with mprotect adding exec bit ([48fc222](https://github.com/desbma/shh/commit/48fc22254ed37160f5efb627f78b4f51339e6dd1) by desbma)

### <!-- 06 -->🚜 Refactor

- Make use of anyhow::ensure ([b9ca66e](https://github.com/desbma/shh/commit/b9ca66ec6b7315686e68a7a49ba23dfc6a76072d) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Add todo lint ([ac17c5c](https://github.com/desbma/shh/commit/ac17c5c5d59d0126149aff06844bf68fe67d195c) by desbma)
- Remove redundant test prefixes ([0a77b41](https://github.com/desbma/shh/commit/0a77b41031087f451626a748a17af064ffaed1cd) by desbma)
- Fix lint for Rust 1.91 ([d4543de](https://github.com/desbma/shh/commit/d4543de5ad010c647287c02b435e7d053384596c) by desbma)

---

## v2025.10.22

### <!-- 01 -->💡 Features

- Don't buffer strace log output ([506cace](https://github.com/desbma/shh/commit/506caceb7068747aed051dbcb1c8b930d5e7b8f8) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Kill(pid, 0) handling ([9885c1a](https://github.com/desbma/shh/commit/9885c1a1444eabb52e2358fc82cf8d1c91d95d82) by desbma)
- Curl integration test ([2f027f1](https://github.com/desbma/shh/commit/2f027f13fb2724a18083152b95a1de96d2f3d7f7) by desbma)
- Stop sequence for sshd ([b3b3248](https://github.com/desbma/shh/commit/b3b32481cbebc49ad374b5b5489c3409a3b02415) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Fix lint ([c6f5ac7](https://github.com/desbma/shh/commit/c6f5ac74acf2434684133592b03ce44036ec2e8a) by desbma)

---

## v2025.9.22

### <!-- 01 -->💡 Features

- Add EWOULDBLOCK to "maybe successful" errnos ([238b20b](https://github.com/desbma/shh/commit/238b20b6c09ce1f95e6a1304626d4eccb499d2d5) by desbma)
- Generic hardening mode (closes #15) ([455336f](https://github.com/desbma/shh/commit/455336f38e8529cbd53dadb4e0b70f22c4ab85e1) by desbma)
- Initial CAP_KILL support ([d2edd5b](https://github.com/desbma/shh/commit/d2edd5bda8e2757fe35212d43430555019bb7175) by desbma)
- CAP_IPC_LOCK support ([343edb7](https://github.com/desbma/shh/commit/343edb792d4a2116f67b2f26935873acadbb3376) by desbma)
- Refresh existing hardening fragment ([b991c28](https://github.com/desbma/shh/commit/b991c2801203bc2a8b138effffb45e1571c2d6e1) by desbma)
- Initialize current working directory ([d2cd3ce](https://github.com/desbma/shh/commit/d2cd3ce56d058f54bbd95d37d5fb82e40b704fa0) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Minor comment typo ([a6f5281](https://github.com/desbma/shh/commit/a6f5281486f7a417e0ba3b19c8d89c18801c1c8f) by desbma)
- Bit shift parsing error ([b004891](https://github.com/desbma/shh/commit/b0048915e303c05bf70a695f944efd1832821ceb) by desbma)
- Msrv ([2b6411c](https://github.com/desbma/shh/commit/2b6411cdbf5b6f97e38b0a9d99c2af0454816b88) by desbma)
- Path resolution for special files ([fe5f2e5](https://github.com/desbma/shh/commit/fe5f2e567493fb150d73fc6c24b3aff977e51792) by desbma)

### <!-- 03 -->🏃 Performance

- Avoid sorting syscall names if we don't show them ([4626c67](https://github.com/desbma/shh/commit/4626c674b6da527c7d9d8d94256cf4a7340c9d04) by desbma)

### <!-- 05 -->🧪 Testing

- Use snapshot testing for verbose unit tests ([f737f55](https://github.com/desbma/shh/commit/f737f55ea3ab5c9810ab5b1010b2ba3017463f30) by desbma)

### <!-- 06 -->🚜 Refactor

- Sort enum members ([76f756d](https://github.com/desbma/shh/commit/76f756d1142e524e52733fae572a04ed67abb484) by desbma)

### <!-- 09 -->🤖 Continuous integration

- Add cargo audit workflow ([3620abe](https://github.com/desbma/shh/commit/3620abea9d34c73fc5c02f86046821b53203e6d4) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Fix lint ([71e9c81](https://github.com/desbma/shh/commit/71e9c8159f59baf6b435fb444f7b228311541d23) by desbma)
- Cleanup unneeded derive ([eb81f33](https://github.com/desbma/shh/commit/eb81f339097a9a4efdf921fbf0c491bc3403c4a3) by desbma)

---

## v2025.7.13

### <!-- 01 -->💡 Features

- Try to use RUNTIME_DIRECTORY first for strace pipe location ([8f3ce35](https://github.com/desbma/shh/commit/8f3ce3543a45707a698156dd3a88aacf19f818ec) by desbma)
- Consider errored syscalls to catch cases like EINPROGRESS ([3e8e4ad](https://github.com/desbma/shh/commit/3e8e4ad8285027d08a6c63f342fb53705650795b) by desbma)
- Identify more successful sycalls returning -1 ([1d971d4](https://github.com/desbma/shh/commit/1d971d458443a60226f9582450669b003426192c) by desbma)

### <!-- 04 -->📗 Documentation

- README: Mention nixpkgs repo ([53f37ce](https://github.com/desbma/shh/commit/53f37ce3ac28e043ce9e483cec0109a6934b11ac) by kuflierl)

### <!-- 10 -->🧰 Miscellaneous tasks

- Ignore verbose clippy lints ([2e96cb3](https://github.com/desbma/shh/commit/2e96cb348bafc45cd85c5d37f9343bf63d857aaa) by desbma)
- Update .gitignore ([e741484](https://github.com/desbma/shh/commit/e741484510211ef912d9570a006abe9eae03bebb) by desbma)
- Update dependencies ([5a398fa](https://github.com/desbma/shh/commit/5a398fa390f30039c4b2ff1472337a4cf5f0c2e7) by desbma)
- Update clippy template ([ee68b02](https://github.com/desbma/shh/commit/ee68b025ad446bff6781159e906cf0bcee1b4c3f) by desbma)

---

## v2025.6.5

### <!-- 02 -->🐛 Bug fixes

- Support kernels without /proc/sys/kernel/unprivileged_userns_clone ([f103b06](https://github.com/desbma/shh/commit/f103b06c756dbb43aec615b590680cc99cbb0f00) by desbma)

### <!-- 08 -->🏗  Build <!-- rumdl-disable-line MD064 -->

- Fix empty commit created by release script when using jujutsu ([4c3e73e](https://github.com/desbma/shh/commit/4c3e73e0d1230ef417f6790a65a78c69d1552678) by desbma)

---

## v2025.6.4

### <!-- 01 -->💡 Features

- Static strace path support at compile time ([da62cee](https://github.com/desbma/shh/commit/da62ceeb227de853be06610721744667c6fe994b) by kuflierl)
- Add support for shell auto-complete generation with clap_complete ([74914dc](https://github.com/desbma/shh/commit/74914dc8cfd74dbd7e051a090cc4c1f561b8cdde) by kuflierl)
- Initial experimental support for systemd user instances ([8114943](https://github.com/desbma/shh/commit/8114943d615e6e0238294af2d3f083dc835f1d0b) by desbma)
- Improve timeout logic when waiting for profiling result ([2b0e5ec](https://github.com/desbma/shh/commit/2b0e5ecdec3f0a763552f282e469a4e18dfa0006) by desbma)
- strace: Parse mac addresses ([8da117a](https://github.com/desbma/shh/commit/8da117afce96ad63529a2a6821af0b85d25a6812) by desbma)
- strace: Handle in/out struct members ([40354fa](https://github.com/desbma/shh/commit/40354fac5e53b010a64985ff42970346df822f2d) by desbma)
- strace: Array index substraction & comments ([b66f934](https://github.com/desbma/shh/commit/b66f934daf340e4f56e6f1f36237bd04c8decd83) by desbma)
- strace: Output macro expressions ([b7b2d8b](https://github.com/desbma/shh/commit/b7b2d8b8ea0197d2e137658fc5c863aba7978fb6) by desbma)
- Remove duplicate options ([eb1b51b](https://github.com/desbma/shh/commit/eb1b51b20affdca110acdcc2bd0ab91de9157067) by desbma)
- strace: More debugging macros ([cec9289](https://github.com/desbma/shh/commit/cec9289a4d6945db9f64d5b4cd1cf98cec2d8684) by desbma)
- Support jujutsu in release script ([00a5f8e](https://github.com/desbma/shh/commit/00a5f8e4805502b0e15f06602b5907ede919b82c) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Use journalctl cursors and a retry loop to fix unreliability/fuzzyness ([c91a967](https://github.com/desbma/shh/commit/c91a96755d6ba6750f74e46f3f54fb428fb5e650) by desbma)
- Improve journald cursor handling logic ([ce02c5c](https://github.com/desbma/shh/commit/ce02c5c4bd7d9542e8927f09a5ca2c3f0bb5ab5e) by desbma)
- Only set NotifyAccess=all in profiling fragment for notify services ([815d0cb](https://github.com/desbma/shh/commit/815d0cb32ec30f9c93b91252f6f00dcf16505736) by desbma)

### <!-- 03 -->🏃 Performance

- Box some large enum members ([57c91bb](https://github.com/desbma/shh/commit/57c91bbe7523ee8958d68d7ef7c3977f5480c3e8) by desbma)

### <!-- 05 -->🧪 Testing

- Update for user instance ([06dacaf](https://github.com/desbma/shh/commit/06dacaf668b19a8b7156241b905bc97ab9e36c0b) by desbma)

### <!-- 06 -->🚜 Refactor

- Man page generation command ([849b9a6](https://github.com/desbma/shh/commit/849b9a6646981c83a72a977b6398371e29d3b928) by desbma)
- strace: Macro as integer expression ([9bb8c28](https://github.com/desbma/shh/commit/9bb8c287597338ac74b84af6ab9e56f3bd2293a6) by desbma)
- NamedConst -> NamedSymbol ([4dcebed](https://github.com/desbma/shh/commit/4dcebed9e44b925c10bfda7a545794ac0c8780eb) by desbma)
- strace: Remove unused buffer format handling ([ad8866a](https://github.com/desbma/shh/commit/ad8866a8007fef98a34de15cbcc45613e98b17fb) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Fix rust 1.87 clipp::unnecessary_debug_formatting spam ([3ce85c4](https://github.com/desbma/shh/commit/3ce85c44c7228255539f9293591cd8d6b2659ea5) by desbma)

---

## v2025.4.12

### <!-- 01 -->💡 Features

- Model disabled mount propagation to host ([70637d4](https://github.com/desbma/shh/commit/70637d4d33b660c73e74cf7304ae69bbcdd916cf) by desbma)
- Support PrivateMounts systemd option ([ca293da](https://github.com/desbma/shh/commit/ca293dac64c6022d802439ad6bfeffb4490fca68) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Handle namespace pseudo files ([6f75bd9](https://github.com/desbma/shh/commit/6f75bd91c0569b4453a3f9880ca78b67fc483803) by desbma)

### <!-- 05 -->🧪 Testing

- Add netns systemd-run test ([7162280](https://github.com/desbma/shh/commit/7162280cf0a0d53cd3f4da6e6e863cb0a3212c1f) by desbma)
- options: Remove checks of options that vary too much between environments ([1f18b17](https://github.com/desbma/shh/commit/1f18b171cf45043fae01ff24aa4b6fb79dc577c9) by desbma)

### <!-- 08 -->🏗  Build <!-- rumdl-disable-line MD064 -->

- Generate systemd syscall classes at build time from systemd-analyze output ([c52a860](https://github.com/desbma/shh/commit/c52a860e31bf476c845d1994f65431f3078bc344) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Update dependencies ([70d2142](https://github.com/desbma/shh/commit/70d21422b42f4848fe9a4b09bf6e32d43c220816) by desbma)
- Update lints, update to 2024 edition ([a625d11](https://github.com/desbma/shh/commit/a625d11d4edbc14eb81c07a9ab197375ae4e989f) by desbma)

---

## v2025.3.13

### <!-- 10 -->🧰 Miscellaneous tasks

- Lint ([5bf6fd2](https://github.com/desbma/shh/commit/5bf6fd20af840846bc8b29bba8e0c8721134f263) by desbma)

---

## v2025.3.12

### <!-- 01 -->💡 Features

- ProcSubset systemd option ([365f76d](https://github.com/desbma/shh/commit/365f76d02de48dce433b8ce88f9cc35ec57f7bc2) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Non leaf symlinks not being canonicalized ([6e90c41](https://github.com/desbma/shh/commit/6e90c418b4a484a31d00193bf4ae682df7642aa9) by desbma)

### <!-- 04 -->📗 Documentation

- README: Update shh run example output ([7ba62e3](https://github.com/desbma/shh/commit/7ba62e32e73fcc947853bf1d7e3cc7c19e950a32) by desbma)
- README: Split crates.io installation instructions + minor tweaks ([7312ae4](https://github.com/desbma/shh/commit/7312ae4dca2bf7c58354b02cc5a261c90385cf2e) by desbma)
- FAQ: Minor typo fix ([9176a6d](https://github.com/desbma/shh/commit/9176a6d095dd3e73ebdefbf16a7ff66598c84aa0) by desbma)

### <!-- 05 -->🧪 Testing

- Add ProcSubset integration test ([4ca7a12](https://github.com/desbma/shh/commit/4ca7a129251a632650f6241abe2382df3b8a26d4) by desbma)

### <!-- 06 -->🚜 Refactor

- Rename 'cl' integration tests to 'options' ([b7e6478](https://github.com/desbma/shh/commit/b7e64789ec90637f6268cbd1ae0d13848fdec980) by desbma)

---

## v2025.2.7

### <!-- 01 -->💡 Features

- Track IPv4 addresses ([b4dc2c1](https://github.com/desbma/shh/commit/b4dc2c19178fa649bccac386f732351532c05de3) by desbma)
- IpAddressDeny (WIP) ([8df9a0c](https://github.com/desbma/shh/commit/8df9a0c55c0ee45e0fd7efe9f2c598ebec23c5b8) by desbma)
- Improve network activity coverage ([d8aa8b5](https://github.com/desbma/shh/commit/d8aa8b53947606f4d2666834aeafe066fa02de33) by desbma)
- Dynamic IpAddressAllow ([4928a4c](https://github.com/desbma/shh/commit/4928a4ca81e5a4ed941a6e7ccc91d1dce6c7a6be) by desbma)
- Reorder options ([2f94302](https://github.com/desbma/shh/commit/2f94302149dea5a66fe7489f44cb7decf22fd8cb) by desbma)
- Greatly simplify SocketBindDeny handling ([25c9bf7](https://github.com/desbma/shh/commit/25c9bf730a435ec5156854eefef3a8aecaece65b) by desbma)
- IPv6 support for IPAddressAllow ([9dc0376](https://github.com/desbma/shh/commit/9dc0376ccb246ef511e3cad8987aa9d42646741f) by desbma)
- Make service reset block ([d95f533](https://github.com/desbma/shh/commit/d95f53397fb8cbec48eada4ab658574b923ac77a) by desbma)
- Add option to edit fragment before applying it ([a83c7ab](https://github.com/desbma/shh/commit/a83c7ab29f35a4b9e92a5d7f7e67f9961bc85d55) by desbma)

### <!-- 04 -->📗 Documentation

- FAQ: Fix typos + mention --merge-paths-threshold option ([9fc6412](https://github.com/desbma/shh/commit/9fc6412b026ca9e957d025e45e6003d043c084d2) by desbma)

### <!-- 05 -->🧪 Testing

- systemd-run: Add curl test ([8cecf59](https://github.com/desbma/shh/commit/8cecf59084077ac74e1e35695e24c9a5b5d27dbe) by desbma)
- Add ping IPv4 & IPv6 tests ([2c96a3f](https://github.com/desbma/shh/commit/2c96a3f8d78ef6f9063bef15b78ddc82450b2ef1) by desbma)

### <!-- 06 -->🚜 Refactor

- Mark unreachable code paths as such ([827e88c](https://github.com/desbma/shh/commit/827e88c6bf1480de626b48c15686c76f75f49dab) by desbma)
- Remove now unneeded CountableSetSpecifier ([975a9af](https://github.com/desbma/shh/commit/975a9af6c0a370fd133b678fe5961defd7cd7386) by desbma)
- Update panic macro usage ([4cc7328](https://github.com/desbma/shh/commit/4cc73288d9d25bc387a8ffa6f2143ada209753a8) by desbma)

---

## v2025.2.6

### <!-- 01 -->💡 Features

- Mkdir syscall ([f25364d](https://github.com/desbma/shh/commit/f25364d8a5e00f6e62b8efc1734f7b3d7fef5b01) by desbma)
- Track current dir ([1d0080b](https://github.com/desbma/shh/commit/1d0080b8c98ff65224e7f02f7276828e1099ceec) by desbma)
- Use current directory to resolve relative paths ([b486593](https://github.com/desbma/shh/commit/b486593667d9ce3f153469a059358e6230dfa605) by desbma)
- Log whole syscall when handling fails ([f8402d8](https://github.com/desbma/shh/commit/f8402d818d31afe68fe6b3a655162c21eb4a471e) by desbma)
- File system deny all + white list ([502ca9d](https://github.com/desbma/shh/commit/502ca9d451bfa72a40559f6503f0bbafaef8eb50) by desbma)
- Filesystem exception whitelist merging ([2263ab4](https://github.com/desbma/shh/commit/2263ab4e015c82cd6b8286d48626f81e59c72b50) by desbma)
- InaccessiblePaths systemd option (WIP) ([aa76500](https://github.com/desbma/shh/commit/aa765008c7ef121b7a44ae26a66fee112d64542d) by desbma)
- InaccessiblePaths dynamic whitelisting + auto merge options ([53a3c10](https://github.com/desbma/shh/commit/53a3c10757761b23429439dd1e06ea94cb6ad3fa) by desbma)
- Handle exec syscalls ([31814d2](https://github.com/desbma/shh/commit/31814d2eda9caff4352d0790eaba68f947f14380) by desbma)
- Support NoExecPaths systemd option + ExecPath whitelisting ([dbf32a4](https://github.com/desbma/shh/commit/dbf32a499aeabc45f30370e0215f5fe3822c31c1) by desbma)
- Handle PROT_EXEC memory mappings ([16345ae](https://github.com/desbma/shh/commit/16345aedbfb03e9ee9bf4e7bd214d800471dfb33) by desbma)
- Handle intermediate symlinks in all paths ([3015caf](https://github.com/desbma/shh/commit/3015caf90dd98b9abba7607aaa106d6853193193) by desbma)
- Parse ELF header to get dynamic linker interpreter ([6cef0c0](https://github.com/desbma/shh/commit/6cef0c0f0bc774e3fc9a1e10aaf845988afe8959) by desbma)
- Parse shebang to handle exec'd scripts ([1175415](https://github.com/desbma/shh/commit/11754157fb36b2c5c93e3b3820edc71dd3a2cbff) by desbma)
- Disable XxxPaths options if an exception for / makes them useless ([4c97afb](https://github.com/desbma/shh/commit/4c97afb274c31f80796391e3a52225f56939327c) by desbma)
- Auto remove .service suffix ([1355caf](https://github.com/desbma/shh/commit/1355caf3f50bc12ab568aebddc8ca809b2b28f7f) by desbma)
- Check for unsupported unit types ([dd09b00](https://github.com/desbma/shh/commit/dd09b00eb4b55cec1c3151b744c01470c82ef911) by desbma)
- Losslessly simplify paths lists when length is below threshold ([4307ef9](https://github.com/desbma/shh/commit/4307ef92fe8e36c6a3200ae928fde9f025e39398) by desbma)
- Prevent InaccessiblePaths/TemporaryFilesystem to be too easily disabled when / is read (WIP) ([407876f](https://github.com/desbma/shh/commit/407876f558178a2ed45d088f22fd2e2bf337861f) by desbma)
- Improve & re-enable InaccessiblePaths second option ([cdba2f5](https://github.com/desbma/shh/commit/cdba2f5c09742b25557ff42f96dd38390502c6ca) by desbma)
- Improve null effect removal ([f08380d](https://github.com/desbma/shh/commit/f08380d66cff98599c0cfdfd5ccceeecf409a3ef) by desbma)
- Split option effects EmptyPath/RemovePath ([5c6814c](https://github.com/desbma/shh/commit/5c6814cd71fcbc7bd99a065bc3c021dc6ae07e0d) by desbma)
- TemporaryFileSystem=xxx:ro & BindReadOnlyPaths=yyy support ([191fb61](https://github.com/desbma/shh/commit/191fb61c9ef399742b30e8d8abf96e84d42afd25) by desbma)
- Go deeper when whitelisting with TemporaryFileSystem ([d8b6ac5](https://github.com/desbma/shh/commit/d8b6ac51cd796913b56f4be4a6615cd9a6ca12e6) by desbma)
- Add systemd option whitelist for testing ([1bd3d49](https://github.com/desbma/shh/commit/1bd3d4963691dc6d272f6d6d8d551320b393e981) by desbma)
- Prevent duplicate BindPaths/BindReadOnlyPaths exceptions + add tests for InaccessiblePaths ([9c952b1](https://github.com/desbma/shh/commit/9c952b130f9713cc05cafcb18d7a039a58738dce) by desbma)
- Log 'systemd-analyze security' "exposure level" ([60d6309](https://github.com/desbma/shh/commit/60d63096240091f809537589c665cda7fa664120) by desbma)
- More explicit error reporting ([9d79ae3](https://github.com/desbma/shh/commit/9d79ae357c428e521e2996170f3176a5fc0a6dd9) by desbma)
- Improve markdown option list output ([f4f4c88](https://github.com/desbma/shh/commit/f4f4c88af499dbe41ad79464aa37c09e954f84a2) by desbma)
- Detect another case of nullified option effect ([5bd0532](https://github.com/desbma/shh/commit/5bd0532e962fe1246cedfe22df9030556ff8322e) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Absolute path computation ([702ca50](https://github.com/desbma/shh/commit/702ca50f6274ec5cfbe53721193ed6f9779115ae) by desbma)
- Remove TODO obsolete comment ([0b20d4b](https://github.com/desbma/shh/commit/0b20d4b46a93ddb7594a29458f9bac9907a73824) by desbma)
- Test for char device defensively ([65e8c74](https://github.com/desbma/shh/commit/65e8c749ac87f1f057e519c852686599f61007c8) by desbma)
- Bind on port 0 handling ([d81a660](https://github.com/desbma/shh/commit/d81a660bdce40d04808f322f50864a0478bdc2df) by desbma)
- InaccessiblePaths handling of Create and Exec action whitelisting ([a358de9](https://github.com/desbma/shh/commit/a358de91fe9c2a035ccd40a568ca6125188439e3) by desbma)
- Open with O_RDONLY ([8014c66](https://github.com/desbma/shh/commit/8014c668392026cb9bef3059b9c4e97cdcff837c) by desbma)
- Don't follow symlinks when resolving paths ([de0d459](https://github.com/desbma/shh/commit/de0d459873ab6367df867c6bbf273692fef5baf2) by desbma)
- Open on symlink path ([096fc4f](https://github.com/desbma/shh/commit/096fc4f9436a7261996ba4beee79785fb3be8f88) by desbma)
- Reading /dev/kmsg requires CAP_SYSLOG ([2df9689](https://github.com/desbma/shh/commit/2df96898e74ffc8f96779d934e07f0ad2bd9efb7) by desbma)
- ProtectKernelLogs=true denies syslog ([39e2aa4](https://github.com/desbma/shh/commit/39e2aa44982faff79d3354b50e3445a38d9bb662) by desbma)
- PrivateDevices=true denies mknod and makes /dev noexec ([7f5b3d5](https://github.com/desbma/shh/commit/7f5b3d509dbbcda34b33d28b3f349b349d118707) by desbma)
- Per option element '-' prefix ([cc6fe8a](https://github.com/desbma/shh/commit/cc6fe8a1699e70c2edfd479b7ec947846e18dc3b) by desbma)
- Passing of network firewalling option ([6d1a361](https://github.com/desbma/shh/commit/6d1a3618d8d732f12906eb8761f4eab323d018ac) by desbma)
- Bind port 0 ([153531e](https://github.com/desbma/shh/commit/153531eb14ca400d8b27a06769a5a8014a613dba) by desbma)
- tests: Dmesg tests depending on system logs ([ed7f5cf](https://github.com/desbma/shh/commit/ed7f5cfa9d65380bb7fe073fd21057d1c88de10c) by desbma)
- Remove option negated by exception on / ([023bb61](https://github.com/desbma/shh/commit/023bb61dfdeb5ea33300d15d684244186ccd3f80) by desbma)
- Sort paths ([e2b75d5](https://github.com/desbma/shh/commit/e2b75d596d7a92cd9a83781e6612b5c8fcc99375) by desbma)
- Ensure paths in PATH env var are accessible ([877f62a](https://github.com/desbma/shh/commit/877f62a5b3f08ea9d37559fe482f07d008e8f392) by desbma)
- Don't make /proc or /run inaccessible ([e66e342](https://github.com/desbma/shh/commit/e66e34242622356a96bf836539615d9f2013e525) by desbma)
- Hide effect not incompatible with Create action ([5cce1b1](https://github.com/desbma/shh/commit/5cce1b128a1f03cb31cd199cf2e22706f8013fbb) by desbma)
- Null effect removal inverted test ([4c228df](https://github.com/desbma/shh/commit/4c228df231676ec6c2084f9d8f9df7349d663ab8) by desbma)
- Debian man page names ([4136bed](https://github.com/desbma/shh/commit/4136bed351390f6696ae3ce190ca4158bff96eeb) by desbma)

### <!-- 03 -->🏃 Performance

- Sort -> sort_unstable ([a3bfba5](https://github.com/desbma/shh/commit/a3bfba592cfd433c81d5cfe0a9effadeeae949ae) by desbma)
- More &'static str conversion ([5265b90](https://github.com/desbma/shh/commit/5265b90e2843124120c958733b0bc24d7b9e8fd0) by desbma)

### <!-- 04 -->📗 Documentation

- Add crates.io link & install instructions ([8986cfb](https://github.com/desbma/shh/commit/8986cfb8ab8d5444deb12e97d8cd335c4c47c249) by desbma)
- Improve description of --network-firewalling and --filesystem-whitelisting options ([4f5a867](https://github.com/desbma/shh/commit/4f5a86792d61a9862340c9cb54d648423bea96b4) by desbma)
- Add FAQ ([8ab785e](https://github.com/desbma/shh/commit/8ab785e4a979df5fc95211cd20640d1eecb9b0d2) by desbma)
- Comment typo ([71548b6](https://github.com/desbma/shh/commit/71548b6200c21da31149bfe027553b5ebfe85022) by desbma)
- Minor option description improvements ([e39c0bc](https://github.com/desbma/shh/commit/e39c0bc6978a1dfcb40de473fc7b078516618ee4) by desbma)
- README: Add shh run examples ([defe380](https://github.com/desbma/shh/commit/defe380d5ea1fd2b633a22d50ad258007a444521) by desbma)

### <!-- 05 -->🧪 Testing

- Fix sched_realtime integration test broken with Python 3.13 ([4fa9d25](https://github.com/desbma/shh/commit/4fa9d257bf49272396a90b45fb43c53f0e5771b1) by desbma)
- Add integration tests running systemd-run ([b59c63d](https://github.com/desbma/shh/commit/b59c63dbe862c39d18a353b99ab4da88cc7db0f3) by desbma)
- systemd-run: Log shh run options ([efa12eb](https://github.com/desbma/shh/commit/efa12eb8db7890218b5629dfb3394dff8bd4d94d) by desbma)
- Simplify mmap W+X commands ([2c83c5f](https://github.com/desbma/shh/commit/2c83c5fdc65e17019ad2c91706f30f92257faf59) by desbma)
- Fix passing file via /tmp ([b927803](https://github.com/desbma/shh/commit/b927803e775e4ac227f0003df8dbfd234c116134) by desbma)

### <!-- 06 -->🚜 Refactor

- Simplify OptionValue::List ([0e9a7fc](https://github.com/desbma/shh/commit/0e9a7fc932822857df5ffb6e41b4bd56160dd193) by desbma)
- Improve error handling for fd type conversions ([db420d3](https://github.com/desbma/shh/commit/db420d3e681bd3c7c5148713fc85db77b0a905cf) by desbma)
- Add convenience constructors for PathDescription ([f74cf59](https://github.com/desbma/shh/commit/f74cf59fd363e9ed7e1818790021add8a653a07e) by desbma)

### <!-- 09 -->🤖 Continuous integration

- Enable systemd-run integration tests ([c3b4d7f](https://github.com/desbma/shh/commit/c3b4d7fa72611eda4c0fab0b33684dd2e10ff269) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Add cargo metadata & rename package to publish on crates.io ([1214fee](https://github.com/desbma/shh/commit/1214feeb6a2ffa5b1b74ea1f2be19e91b21f8fe7) by desbma)
- Lint ([3763bc0](https://github.com/desbma/shh/commit/3763bc072c422e1fc8288f7a3e46d47cba6b6ea0) by desbma)
- Update lints ([418bb2a](https://github.com/desbma/shh/commit/418bb2ac739a03e9ff34ab44eb9f9fd42012a234) by desbma)

---

## v2025.1.16

### <!-- 01 -->💡 Features

- Update options for systemd v257 ([2ca1c42](https://github.com/desbma/shh/commit/2ca1c42bc64e15ac0a6a249879a6427142c3be7b) by desbma)
- Add shh version in unit fragment header ([81bf6fd](https://github.com/desbma/shh/commit/81bf6fdbbde46556c18b3d329ad629db8f3d5487) by desbma)

### <!-- 02 -->🐛 Bug fixes

- strace-parser: Indexed arrays ([f3c0c2f](https://github.com/desbma/shh/commit/f3c0c2ff529fb051051246447063a36700b5885a) by desbma)

### <!-- 04 -->📗 Documentation

- Add changelog ([01ca7a1](https://github.com/desbma/shh/commit/01ca7a1c246ef9b87c68a5e161744b2dc04046d6) by desbma)
- Add man pages ([53ba284](https://github.com/desbma/shh/commit/53ba28462f53a3d4a785679594b6662bc8185148) by desbma)
- README: Add portability warning ([a9439ae](https://github.com/desbma/shh/commit/a9439ae72af4039987de64e9a1e168598f9df766) by desbma)
- Update changelog template ([e666607](https://github.com/desbma/shh/commit/e6666075082198b23ec15e26468d45a0e196b73c) by desbma)

### <!-- 05 -->🧪 Testing

- Add mknod integration test ([c6284af](https://github.com/desbma/shh/commit/c6284af106ddfbe891b424ee5ef587ee300a7a30) by desbma-s1n)
- Simplify reference string definitions ([6971f54](https://github.com/desbma/shh/commit/6971f54b281022258a8ea076fa075b1240d304cb) by desbma)
- Fix integration tests for PrivateTmp=disconnected broken by 2ca1c42 ([7a32f7e](https://github.com/desbma/shh/commit/7a32f7e53ff6270dfcc069292def1feaa0933fb0) by desbma)

### <!-- 06 -->🚜 Refactor

- Drop peg strace parser ([5f1a98c](https://github.com/desbma/shh/commit/5f1a98cd46195a0781a2c81b0c2b6e79deccd787) by desbma)
- summary: Split summary into per syscall group functions ([83fc818](https://github.com/desbma/shh/commit/83fc81824ee9565b9f222e3701e3769dc12ce28c) by desbma)
- Factorize unit fragment header creation ([0687e63](https://github.com/desbma/shh/commit/0687e6313ce98bc865b8624e42fa11b99243bb34) by desbma)

### <!-- 08 -->🏗  Build <!-- rumdl-disable-line MD064 -->

- Release script auto version ([6fbca7e](https://github.com/desbma/shh/commit/6fbca7e9e590064235218b9b97a47c9d43b59a78) by desbma)
- Remove unmaintained prettier pre-commit hook ([9c8a960](https://github.com/desbma/shh/commit/9c8a96027392115a53b0afa45e15403d3acab196) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Update lints for rust 1.83 ([ca2d791](https://github.com/desbma/shh/commit/ca2d79142073c0247c9b2d9d9ff3d7074ad761bf) by desbma)
- Add pre-commit hooks ([15df8ba](https://github.com/desbma/shh/commit/15df8ba7564b1ad879e3f33487c59827a786fd84) by desbma)

---

## v2024.11.23

### <!-- 01 -->💡 Features

- Support for CapabilityBoundingSet systemd option (WIP) ([8f6a472](https://github.com/desbma/shh/commit/8f6a4725ac322a85b38e417f45c4b6bb2f216b34) by desbma)
- Cl goodies ([57fbeb5](https://github.com/desbma/shh/commit/57fbeb52b4ddc0f41a3b6bd44357135c68367e10) by desbma)
- Support CAP_BLOCK_SUSPEND capability ([8e0530c](https://github.com/desbma/shh/commit/8e0530c558aaed20479c9c2591794446e467831f) by desbma)
- Support CAP_BPF capability ([62bb876](https://github.com/desbma/shh/commit/62bb8762a20688ad0c11d8a6c601363c0422c739) by desbma)
- Support CAP_SYS_CHROOT capability ([ca7ab16](https://github.com/desbma/shh/commit/ca7ab16bbb297d38b16805fe5153e60a6cc57079) by desbma)
- Support CAP_NET_RAW capability ([47f333a](https://github.com/desbma/shh/commit/47f333a9bd4eb9fd724773eb66d827d8cfdd49bd) by desbma)
- Support CAP_SYS_TIME capability ([8f47d34](https://github.com/desbma/shh/commit/8f47d347369fc0fe260c167439921c4b46d97c5c) by desbma)
- Support CAP_PERFMON capability ([e717bdd](https://github.com/desbma/shh/commit/e717bdd137e88efb0e3d48926dd5805829e261aa) by desbma)
- Support CAP_SYS_PTRACE capability ([f46a220](https://github.com/desbma/shh/commit/f46a2206e6811830b64d350ceda130dd1d522cd8) by desbma)
- Support CAP_SYSLOG capability ([9c5f65f](https://github.com/desbma/shh/commit/9c5f65f979d975c300db7c14033d66b93281c59d) by desbma)
- Support CAP_MKNOD capability ([169536e](https://github.com/desbma/shh/commit/169536e42977115afa3f931b1a387fc25069a510) by desbma)
- Support CAP_SYS_TTY_CONFIG capability ([b348788](https://github.com/desbma/shh/commit/b3487883532c2f15d4c5c77ab702360ad436c327) by desbma)
- Support CAP_WAKE_ALARM capability ([94082a0](https://github.com/desbma/shh/commit/94082a0c2bb0f009db0ef1e545a3bbf1d6baac4a) by desbma)
- Support negative sets ([baeea83](https://github.com/desbma/shh/commit/baeea830eae03062be7f664fa6cd42ca25ce37fe) by desbma)
- Changeable effects ([fc69691](https://github.com/desbma/shh/commit/fc6969181148176a3f3876ee66e251ed3d135975) by desbma-s1n)
- Add network firewalling option ([4722239](https://github.com/desbma/shh/commit/4722239c8fb3c68b8a05dcb3006d47e12321dd7a) by desbma)

### <!-- 02 -->🐛 Bug fixes

- Force StandardOutput=journal when profiling ([852b37c](https://github.com/desbma/shh/commit/852b37cd8ecb70ed792d321b695b9b2c656fae59) by desbma)
- Comment typo ([04b1887](https://github.com/desbma/shh/commit/04b1887084c543df07af8c348bb90e129aaa8341) by desbma)
- Comment typo ([63770db](https://github.com/desbma/shh/commit/63770dbb3817f54cd8e43d75f4a22c9e42f3cd2d) by desbma-s1n)

### <!-- 04 -->📗 Documentation

- README: Minor clarification ([fb5c6af](https://github.com/desbma/shh/commit/fb5c6af1d145d7bc4f48629567ce6cd6f9133f29) by desbma)
- Add comments ([d91cd42](https://github.com/desbma/shh/commit/d91cd4207551ac4a96e8804da966708b4922ab89) by desbma)
- Add option model comment ([4cc41a9](https://github.com/desbma/shh/commit/4cc41a98fec31244d49abe1968a525be6bd42fe8) by desbma)
- Update capabilities TODOs ([0dc33c0](https://github.com/desbma/shh/commit/0dc33c05c4ee1e7cc98792c6bb62a11572125b63) by desbma)
- Add autogenerated list of supported systemd options ([9ea16cb](https://github.com/desbma/shh/commit/9ea16cba73908a4ead02d7d07f4f55aed7423a92) by desbma)

### <!-- 05 -->🧪 Testing

- Add CapabilityBoundingSet integration tests ([a98859a](https://github.com/desbma/shh/commit/a98859a2e0be45725627206697ef10d1a50992b5) by desbma-s1n)

### <!-- 06 -->🚜 Refactor

- peg: Match on rules instead of tags ([cb97a99](https://github.com/desbma/shh/commit/cb97a998e1d70f53c48f89050c8ce2f458f0b839) by desbma-s1n)
- Effect/option types ([26c7f41](https://github.com/desbma/shh/commit/26c7f41977010492f85e74efd623b40a526f53ae) by desbma)
- String -> & 'static str ([af995f0](https://github.com/desbma/shh/commit/af995f05218a44b0ee5abe62964d54ffa4abb2e9) by desbma)
- Replace lazy_static by LazyLock ([192c8ad](https://github.com/desbma/shh/commit/192c8ad8f7d49a1fa75b8c777dd2ca564140be16) by desbma)
- Use Option::transpose ([bc55cb1](https://github.com/desbma/shh/commit/bc55cb1581679628e1fb737a625e12cbca63a917) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- Update release script ([c1b79db](https://github.com/desbma/shh/commit/c1b79db77758dec8a321b6dd62626766be9d89c1) by desbma)
- Enable more lints ([7620b50](https://github.com/desbma/shh/commit/7620b50e13dbc1d864a3f7ce515d030c49310354) by desbma)
- Update dependencies ([5c4454b](https://github.com/desbma/shh/commit/5c4454bc96eed23e307b774e992b788e143c5243) by desbma)

---

## v2024.6.4

### <!-- 01 -->💡 Features

- Add error context if starting strace fails ([eb0bca2](https://github.com/desbma/shh/commit/eb0bca27f774a72a17e313a4b4f25e546ac363c2) by desbma-s1n)
- Add PEG based Pest parser ([d0c570f](https://github.com/desbma/shh/commit/d0c570fecdc5bdb9456ea9a30d7b500c98c91a8b) by desbma-s1n)
- Add optional strace log mirror output ([76f3c14](https://github.com/desbma/shh/commit/76f3c1474645e2e7522c26ede670012a94ec2136) by desbma-s1n)
- Combinator based parser ([40086ae](https://github.com/desbma/shh/commit/40086ae63824351d7b67cedc191b3c9c3724fab0) by desbma-s1n)

### <!-- 02 -->🐛 Bug fixes

- Handling of '+' prefixed ExecStart directives ([776b146](https://github.com/desbma/shh/commit/776b14624a27fd20f64bd879491f8344c6872887) by desbma)
- Clippy false positive ([0ec360b](https://github.com/desbma/shh/commit/0ec360b36227bcd0570c372cc75b350eed7c3583) by desbma)

### <!-- 03 -->🏃 Performance

- Add parse_line bench ([c57daee](https://github.com/desbma/shh/commit/c57daeead9e5d31f2ea7f97063102988f39073ae) by desbma-s1n)

### <!-- 06 -->🚜 Refactor

- Improve incomplete syscall types + move handling out of parser ([ae3ea4f](https://github.com/desbma/shh/commit/ae3ea4fcfee7eca8a67d4e6a307553e01a0f5223) by desbma-s1n)
- Remove legacy regex parser ([d43a9a0](https://github.com/desbma/shh/commit/d43a9a0a2c3eaccaa69cb356eebe7a0902ece4d4) by desbma-s1n)

### <!-- 10 -->🧰 Miscellaneous tasks

- Merge imports ([bd6b6b5](https://github.com/desbma/shh/commit/bd6b6b57ff270c2ec1b6dc5d86d770d8a353b427) by desbma-s1n)

---

## v2024.4.5

### <!-- 01 -->💡 Features

- Build deb with glibc ([09e6f66](https://github.com/desbma/shh/commit/09e6f66d8d35139350b0b442b1e3696a41560381) by desbma-s1n)

### <!-- 02 -->🐛 Bug fixes

- Strace array parsing (fixes #3) ([be5dd32](https://github.com/desbma/shh/commit/be5dd32d188094822bca2394da0c2d53805d86b8) by desbma)
- Parsing of multiline ExecStartXxx commands ([91d363c](https://github.com/desbma/shh/commit/91d363c1a5d66241daa4297ae46c88cdb138483a) by desbma-s1n)
- Handling of required command line multiple arguments ([79ec626](https://github.com/desbma/shh/commit/79ec6267239e3b29d0576ca62f954c1cabfb60c6) by desbma-s1n)

### <!-- 04 -->📗 Documentation

- Swap official/mirror repository roles ([a782302](https://github.com/desbma/shh/commit/a782302d18a55e2e549d0ef257ef1c84ebcec956) by desbma)

### <!-- 10 -->🧰 Miscellaneous tasks

- More clippy lints ([734c090](https://github.com/desbma/shh/commit/734c0901f9156a1d995a6d4b60370e2aeeba6ece) by desbma)
- Modeling -> model ([b0526b5](https://github.com/desbma/shh/commit/b0526b500757496a3829c262c19eb61666396f59) by desbma-s1n)

---

## v2023.12.16

### <!-- 02 -->🐛 Bug fixes

- Stopping some services like nginx ([c80f428](https://github.com/desbma/shh/commit/c80f4280843dc5782b852dd620abb965b76a7aac) by desbma)
- Don't wait on systemctl if we don't need to ([b08881d](https://github.com/desbma/shh/commit/b08881d1e8572ebf867aa298d446a51798f92c78) by desbma)

---

## v2023.12.9

### <!-- 01 -->💡 Features

- Support services with multiple ExecStartPre/ExecStart/ExecStartPost directives ([30d15b5](https://github.com/desbma/shh/commit/30d15b5221f459f0d2a67041a926d521407e3841) by desbma)

---

## v2023.12.1

### <!-- 01 -->💡 Features

- README: Add blogpost backlink ([bcb50af](https://github.com/desbma/shh/commit/bcb50afb3ece1ec6ec37c9fd05df8fee1d54ef7c) by desbma-s1n)
- Parse strace version ([d4064c6](https://github.com/desbma/shh/commit/d4064c632152726a3ab02b7e057e10452b89a8e0) by desbma-s1n)

### <!-- 02 -->🐛 Bug fixes

- Systemd rc version parsing ([5c8ec20](https://github.com/desbma/shh/commit/5c8ec204dcc726bb36b296e4d81b72d30857fd76) by desbma-s1n)

### <!-- 04 -->📗 Documentation

- README: Add repo links ([d1d7102](https://github.com/desbma/shh/commit/d1d7102aff930d6d92765efcae4ae24a78514920) by desbma)
- README: Add AUR link ([2881aa2](https://github.com/desbma/shh/commit/2881aa2859d40d84f97972335b8f1eb8b3d99613) by desbma)
- README: Add badges ([e549755](https://github.com/desbma/shh/commit/e549755f2317e7e937c5ca3ee247756422cf8548) by desbma)

---

## v2023.10.26

### <!-- 02 -->🐛 Bug fixes

- List of address families missing some chars ([75eba5f](https://github.com/desbma/shh/commit/75eba5f2d34ff165b968cf98d1bfd2f1075c0ffa) by desbma-s1n)

---

## v2023.10.19

### <!-- 02 -->🐛 Bug fixes

- Work around inconsistent strace 5.10 output ([86e9d54](https://github.com/desbma/shh/commit/86e9d54953174d38ea63a9270d7248e93b944f74) by desbma-s1n)

---

## v2023.10.2

### <!-- 01 -->💡 Features

- Support LockPersonality systemd option ([d46c422](https://github.com/desbma/shh/commit/d46c4221b4a42d575895d4b8c09879b00ec6e8f8) by desbma-s1n)
- Support RestrictRealtime systemd option ([93e9efb](https://github.com/desbma/shh/commit/93e9efbc28fce9a9167d62331e38be7b7d42d0a5) by desbma-s1n)
- Support ProtectClock systemd option ([f995ed2](https://github.com/desbma/shh/commit/f995ed28f67dd26bc8fc187f3d08aaeaa9f99267) by desbma-s1n)
- Support SocketBindDeny systemd option ([4927217](https://github.com/desbma/shh/commit/492721769b44854b3345b4932147c46946dd3551) by desbma-s1n)

### <!-- 02 -->🐛 Bug fixes

- Track socket protocols per process ([0b67312](https://github.com/desbma/shh/commit/0b6731261f8fedebbbc5beac2c18a61cb38bc546) by desbma-s1n)

### <!-- 05 -->🧪 Testing

- Script to run integration tests as {user,root} and from /{home,tmp} ([0dfe73f](https://github.com/desbma/shh/commit/0dfe73feb4fa5b2971516f9ec75c6aed883ab085) by desbma-s1n)
- Simplify dmesg test ([92cef27](https://github.com/desbma/shh/commit/92cef27df1ba6d6419e8fbe6fa127fa0339ead39) by desbma-s1n)

---

## v2023.9.27

### <!-- 01 -->💡 Features

- Detect unsupported services and throw error ([c3cab7b](https://github.com/desbma/shh/commit/c3cab7b65017abe9f9ddd998dd7cdc046d3bef5c) by desbma-s1n)
- Support RestrictAddressFamilies systemd option ([10d0dad](https://github.com/desbma/shh/commit/10d0dad0cc7327899391f0401fceaaf6dbe7b664) by desbma-s1n)
- Support MemoryDenyWriteExecute systemd option ([3d0daf1](https://github.com/desbma/shh/commit/3d0daf1efa6916abf7d822e380548541cda47f77) by desbma-s1n)
- Improve summary code to do a single hashmap search + support some more syscalls ([8dd0668](https://github.com/desbma/shh/commit/8dd06680ed0525fc12b89d12b3ca2147e78f53a0) by desbma-s1n)
- Add optional aggressive mode + support PrivateNetwork systemd option ([1cdb462](https://github.com/desbma/shh/commit/1cdb4627d07ab1c838e83f4b1351b1678b764351) by desbma-s1n)
- Support SystemCallArchitectures systemd option ([8f66c05](https://github.com/desbma/shh/commit/8f66c0586496849c5cb7a8ded04bf8541dc6c6e0) by desbma-s1n)
- Return EPERM instead of killing with signal when denied syscall is called ([5aefc36](https://github.com/desbma/shh/commit/5aefc36d85d9eb47c360f572fbb68fe8f36853d5) by desbma-s1n)

### <!-- 02 -->🐛 Bug fixes

- Recvmsg strace parsing ([b393dda](https://github.com/desbma/shh/commit/b393dda3d450bdd5e9bc481fda2317582c293fbd) by desbma-s1n)
- Handling of systemd syscall classes containing classes ([f98d508](https://github.com/desbma/shh/commit/f98d508e0cbd995b91f1ed3342b664c6dd5e3359) by desbma)

### <!-- 09 -->🤖 Continuous integration

- Initial GitHub actions config ([5695367](https://github.com/desbma/shh/commit/56953676d1464acb4799706c31f48c039ecabbe6) by desbma-s1n)
- GitHub actions release workflow ([12d0212](https://github.com/desbma/shh/commit/12d02127c8ad7d8a87cf385870d87c1d7a8b433a) by desbma-s1n)

### <!-- 10 -->🧰 Miscellaneous tasks

- Lint ([bc90525](https://github.com/desbma/shh/commit/bc90525d7c2c94bd9adef53de1a8695317f3647f) by desbma-s1n)
- Add release script ([7997c99](https://github.com/desbma/shh/commit/7997c991e6983bd59ccbd2c47af60e1216f481c0) by desbma-s1n)
