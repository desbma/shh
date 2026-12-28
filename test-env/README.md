# Test environment

Scripts to run the integration tests in a disposable virtual machine, booted with `systemd-vmspawn`. Each run uses a temporary overlay, so the installed system is never modified. The repository is mounted read-write at `/src`.

## Usage

Install the host packages listed at the top of [`setup`](setup), then from the repository root:

```sh
./test-env/setup debian-trixie  # Install the system, or update its packages if it exists
./test-env/run debian-trixie systemctl --version  # Run a single command as root
./test-env/clean debian-trixie  # Delete the system
```

The scripts call `sudo` on the host.

The `test-all` and `test-stress` scripts at the root of the repository run the tests in this environment, using [`run-test`](run-test) as the Cargo test runner.

## Supported distributions

Only x86_64 is supported.

| Distribution | Name | Integration tests |
| --- | --- | --- |
| Debian 13 (Trixie) | `debian-trixie` | All |
| Debian unstable (Sid) | `debian-sid` | All except `options`, whose snapshots depend on Trixie program versions |
| Ubuntu 24.04 LTS (Noble) | `ubuntu-noble` | Same as Sid, without the weborf test (the packaged unit does not start) |
| Ubuntu 26.04 LTS (Resolute) | `ubuntu-resolute` | Same as Sid |
| Arch Linux | `arch` | Same as Sid, without the weborf test (no package) |
