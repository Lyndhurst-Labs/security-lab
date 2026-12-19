# security-lab

A disposable Debian 13 ARM64 virtual machine for evaluating potentially malicious software on an Apple Silicon Mac. The guest has no network device at all, no shared directories and no host sockets. Docker Engine runs inside the guest only. Maintained by Lyndhurst Labs.

It is a thin Python wrapper (standard library only) around [vfkit](https://github.com/crc-org/vfkit), a command line tool for Apple's Virtualization.framework. Isolation is checked at runtime by `make verify`, not only declared in configuration. See [SECURITY.md](SECURITY.md) for the threat model and residual risks.

**It is not** a guarantee. A hypervisor bug could let guest root escape. It has no way to move files in or out, no network, and no time sync. See "Not supported".

## Requirements

- Apple Silicon Mac, macOS 13 or newer, `.lab/` on APFS (baselines are APFS clones).
- About 5 GB free, plus up to `disk_gib` (default 32) if the guest fills its disk.
- Command line tools, for `/usr/bin/python3` (3.9). Everything else used is part of macOS (`curl`, `tar`, `hdiutil`, `codesign`, `lsof`).
- No Homebrew, no sudo. Nothing is installed outside this directory.
- The first `make create` downloads from `github.com`, `cloud.debian.org`, `snapshot.debian.org` and `download.docker.com` on the host. The VM never has network access.

## Quick start

```
make create     # downloads and verifies inputs, builds the baseline, clones instance "lab"
make start      # boots, then verifies isolation; stops the VM if verification fails
make shell      # root shell on the guest serial console (Ctrl-] detaches)
make reset      # throw away guest changes: fresh disk from the baseline
make destroy    # delete the instance
```

Measured on an M5 Pro: cold `make create` about 2.5 min, warm `make create` about 1 s, `make start` including verification about 9 s, `make reset` of a running VM about 12 s.

## Commands

All instance commands take `NAME=<name>` (default `lab`; lowercase letters, digits and `-`, up to 31 characters, starting with a letter). Each command only touches `.lab/instances/<name>`.

| Target | What it does |
|---|---|
| `make create` | Build the baseline if missing or out of date, then clone instance `NAME`. If the instance exists it is left unchanged. Waits while another command builds or clones the baseline. |
| `make start` | Check vfkit, baseline and disk, boot, run all checks. If any check is not PASS the VM is stopped and the command fails. The VM is also stopped if the command fails, cannot write its output or is interrupted (Ctrl-C, SIGTERM, SIGHUP) before verification succeeded. Three cases can still leave it running unverified: SIGKILL of the command, a crash of the Python interpreter, or a failure of the cleanup itself (vfkit does not exit, or the processes cannot be listed), which is reported as an error. Nothing records that such a VM is unverified: `make status` shows it as `running` if its launch was recorded and as `NOT STOPPED` if not, and `make start` refuses an unrecorded one. `make stop` recovers it (see "After an interrupted start"). If the VM is already running, it is only verified, never stopped. If that verification does not succeed or ends in an error, stderr says `NOT verified` and that the VM may still be running; `bin/lab start <name>` then exits with the verify result, or 1 on an error. |
| `make stop` | Stop the VM (SIGTERM, then SIGKILL). |
| `make status` | Show running state, devices, limits, disk use, and the instance's baseline digest compared with the current one (`STALE`, or `INCOMPLETE RESET` if a reset did not finish). `bin/lab status <name>` exits 1 if the instance does not exist, if a VM process that was not recorded still holds its disk (`make stop` recovers it), or if the processes cannot be listed. Through `make`, any failure of start, status or verify is exit 2 and success is 0 (see "Reading verify output"). "Running" only means a recorded vfkit process exists, not that it was verified. Status neither checks isolation nor remembers a past check, and says so on an `isolation: NOT ATTESTED` line whenever a VM is present. Use `make verify` to check. |
| `make shell` | Attach to the serial console. Needs a terminal. |
| `make verify` | Run all isolation checks on the running VM. |
| `make reset` | Replace the instance disk and EFI variables with fresh clones of the baseline. Both clones are made before either file is replaced. If a reset is interrupted, `make start` refuses the instance until a reset completes. A running VM is restarted and re-verified; a stopped VM stays stopped. |
| `make destroy` | Stop and delete the instance. |
| `make clean` | Delete the cached baseline and downloads (not instances; refuses if any instance exists, and refuses as busy while another command builds or clones the baseline). |
| `make test` | Unit tests. No VM is started. |
| `make test-e2e` | End-to-end tests with real VMs named `selftest-*`, including deliberately broken ones. Takes several minutes. |
| `make lock-packages` | Maintainer step: re-resolve and pin the package list (see "Updating pins"). |

## Changing limits

Edit `lab.json`. All three keys are required.

| Key | Default | Allowed |
|---|---|---|
| `cpus` | 4 | 1 to the host core count |
| `memory_mib` | 8192 | 1024 to 75% of host RAM |
| `disk_gib` | 32 | 8 to 1024 |

- `cpus` and `memory_mib`: stop and start the VM. A running VM no longer matches `lab.json`, so `make verify` reports FAIL on `H-ARGV` and `H-LIMITS` until you do.
- `disk_gib` is part of the baseline: run `make create` (rebuilds the baseline, about 2.5 min), then `make reset`. Until `make reset`, existing instances keep the old disk size and `make start` refuses them.

## Reading verify output

```
PASS     H-DEVICES     [host] devices [...]
NOT RUN  G-ROUTES      [guest] missing, malformed or incomplete: routeget; default routes v4=0 v6=0; ...
```

- `PASS`: the check observed what it claims. `FAIL`: it observed a violation. `NOT RUN`: it could not observe, or could not show that its observation was complete (VM stopped, console busy, missing tool, failed lsof, malformed or truncated output). `NOT RUN` is never treated as success.
- Exit code of `bin/lab verify <name>`: `0` all 21 checks PASS; `1` at least one FAIL; `2` no FAIL but at least one NOT RUN. `make` reports any failure as its own exit code 2, so scripts that need to tell the cases apart should call `bin/lab` directly.
- `[host]` checks (`H-*`) inspect the vfkit process from outside the guest: binary hash and signature, exact command line, device list, open files and sockets, environment, disk size. They are the authoritative evidence.
- `[guest]` checks (`G-*`) run a probe over the console. Guest root can forge these, so they only corroborate the host checks.
- While `make shell` is attached, guest checks are NOT RUN because the console is in use.

## After an interrupted start

A running VM is not evidence that it was verified. Verification is a result at one point in time: `make start` and `make verify` print it, and it is stored nowhere. `make status` neither checks isolation nor remembers a past check. Whenever a VM is present it prints a line starting `isolation: NOT ATTESTED`.

`make start` stops the VM on every way out before verification succeeded, except when the command is killed with SIGKILL, the Python interpreter crashes, or the cleanup itself fails. What `make status` then shows:

- Killed or crashed after the VM was recorded: `running`, and `bin/lab status <name>` exits 0. This is the same output as for a VM whose verification passed.
- Killed or crashed before the VM was recorded: `NOT STOPPED: unrecorded vfkit pid ...`, and `bin/lab status <name>` exits 1. `make start` refuses the instance, and `make verify` reports every check `NOT RUN` with `no recorded VM is running`.
- The cleanup failed: `make start` reported an error. Status shows `running` or `NOT STOPPED`, depending on how far the cleanup got, or an error if the processes cannot be listed.

To recover, run `make stop NAME=<name>`, then `make start NAME=<name>` (`NAME` defaults to `lab`). A fresh start stops the VM if verification fails. To check a recorded VM in place instead, run `make verify NAME=<name>`. `make start` on a VM that is already running only verifies it and never stops it, even when that verification fails. It then prints a line starting `<name>: NOT verified:` on stderr, which says the VM may still be running; `make status NAME=<name>` shows whether it is.

## Using the shell

`make shell` attaches to the guest's serial console as root. Ctrl-] detaches (the VM keeps running). Guest output passes through a filter that drops clipboard, query and mouse escape sequences. The console has no resize support: set the size by hand, for example `stty rows 50 cols 160`. The shell adds no network, mount or credential path.

## Layout

```
Makefile, bin/lab      entry points (bin/lab runs under /usr/bin/python3 -I)
labvm/                 core.py paths and pins, build.py baseline, vm.py vfkit, verify.py checks, console.py shell, cli.py
guest/                 user-data, provision.sh (baseline build), probe.sh (guest probe)
lab.json               CPU, memory, disk limits
image.lock.json        pinned vfkit, Debian image, package repositories, Docker versions and .deb files
tests/                 test_unit.py, test_e2e.py
docs/                  architecture.md, artex-compatibility.md
.lab/                  all local state (git-ignored): downloads, baseline, instances
```

## Updating pins

Everything `make create` fetches is pinned in `image.lock.json`.

1. Edit the entries you want to change: `vfkit` (url, sha256, team_id), `image` (url, sha512), `repos` (snapshot URL, `inrelease_sha256`, `packages_sha256`), `docker.packages` (exact versions from Docker's repository, for example the newest `5:29.x` for trixie), `docker.key_url` and `docker.key_sha256` (Docker's signing key; `key_fingerprint` is informational). Take the hashes from files you downloaded yourself over HTTPS.
2. Run `make lock-packages`. It also fetches Docker's current `InRelease` and arm64 `Packages` index (unpinned, because Docker changes them with every release). It boots a network-less VM in which apt checks Docker's signature with the pinned key and resolves the Debian packages and the exact Docker versions together. It then rewrites the `debs` list, taking each Docker `.deb`'s sha256 from the index the VM verified. It fails if apt cannot verify a repository or if the Docker packages resolved are not exactly the pinned ones.
3. Review `git diff image.lock.json`, then `make create` (the baseline rebuilds because its inputs changed) and `make test-e2e`.

## Not supported

- Getting files into or out of the VM. There is deliberately no mechanism. Adding one needs a new device type, its own allowlist entry, checks and positive controls (see AGENTS.md).
- Network access of any kind, port forwarding, clipboard, audio, graphics.
- Time sync: the guest clock drifts after the host sleeps.
- Console resize, nested virtualization, x86_64 guests.

## License

Copyright 2026 Lyndhurst Labs. Licensed under the [Apache License, Version 2.0](LICENSE).

The license covers the files in this repository. The software that `make create` downloads (vfkit, the Debian image and packages, Docker's packages) is not part of this repository and keeps its own licenses.
