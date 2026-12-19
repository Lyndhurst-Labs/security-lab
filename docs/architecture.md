# Architecture decision record

## Requirement

An ARM64 Linux VM on Apple Silicon for evaluating potentially malicious software, with no network device, no host mounts, Docker Engine entirely inside the guest, disposable instances, and isolation that can be verified while it runs. Prefer a maintained tool to custom virtualization code.

## Options

**Lima v2.3.1.** Its Virtualization.framework driver always attaches a user-mode network device for `eth0`, even with an empty `networks` list (`pkg/driver/vz/vm_darwin.go`, `attachNetwork`). Its workflow also relies on SSH and cloud-init. A guest without a network adapter is not an available configuration. A good tool, but the wrong fit for this requirement.

**UTM v5.0.9.** Can run without a network device. It needs its GUI application open while VMs run, `utmctl` does not work over SSH or before login, and its configuration surface includes sharing, clipboard and audio options that would all need to be checked.

**Custom Swift on Virtualization.framework.** Most control. We would own the code, signing and maintenance.

## Decision

**vfkit v0.6.4** (Apache-2.0, maintained by the crc-org project; the release binary is notarized and signed by Red Hat). It is a thin command line over the native framework and attaches only the devices named on its command line. That makes the device list auditable from the running process: `lab verify` reads the process's argv, open files and sockets from the host.

The VM gets three devices: a raw disk (`virtio-blk`), a serial console on a pty (`virtio-serial,pty`) and `virtio-rng`. Nothing else is rendered (`labvm/vm.py`, `render_argv`), and the allowlist in `labvm/verify.py` rejects anything else.

Guest: Debian 13 genericcloud image, kernel 6.12. Docker Engine 29.10.2, containerd 2.4.3, Compose 5.8.1 and buildx 0.39.1 come from Docker's own apt repository (`download.docker.com`, trixie, stable). Debian 13 ships Engine 26.1.5 with no newer backport, and software we want to evaluate needs Engine 28 or newer. Docker's `.deb` files are pinned by sha256; Docker's signature is checked when the pins are taken, not at build time, because its index is not a frozen archive (see SECURITY.md). Their Debian dependencies and everything else come from Debian, pinned through snapshot.debian.org (main and security).

## How it fits together

- **Provisioning has no NIC either.** The host downloads and verifies everything. The build VM gets a seed ISO and a package tar as extra disks, installs Docker's `.deb` files by path and their dependencies from a local Debian repository (apt checks the signatures), and shuts down. Those extra disks exist only in the build VM, never in a lab instance.
- **Baseline and instances.** The result is a read-only baseline (disk plus EFI variables). Instances are APFS clones (`cp -c`), so creating or resetting one takes about a second. Create clones into a staging directory and renames it into place. Reset writes a `reset.incomplete` mark, clones both files next to the old ones, replaces them, records the baseline digest and removes the mark; `start` refuses an instance that still has the mark.
- **One build lock.** `create`, `reset`, `clean` and `lock-packages` hold `.lab/baseline.lock` while they change the baseline, `baseline.work` or `downloads`, or clone from the baseline. Each command takes it once; `clean` refuses instead of waiting. `create` reads `image.lock.json` only once it holds the lock, and records and builds from that one copy.
- **Nothing left behind.** `start` treats the VM as its responsibility from before the launch until verification succeeds, and stops it on any other way out. SIGINT, SIGTERM and SIGHUP become exceptions; after the first one the others are ignored. A signal during the fork and exec of vfkit is raised only after the child exists, so cleanup can find it. On its way out, `lab` stops anything it launched and did not verify, and kills any build VM it started. No verification result is stored: `status` shows only whether a recorded vfkit runs and says that this does not attest isolation. A `start` that finds the VM already running verifies it but does not stop it. When that verification does not succeed, it says the VM is not verified and may still be running.
- **Digest.** The baseline is recorded with `lab-sparse-sha256-v1`: a sha256 over the file size and each data extent (offset, length, bytes), skipping holes. A 32 GiB mostly empty disk hashes in seconds. It is not the plain sha256 of the file, but any change in content, size or layout changes it.
- **Console.** The shell and the verify probe use the serial console through a pty owned by vfkit. There is no helper daemon, no SSH and no agent in the guest. Guest output passes through an allowlist filter before it reaches the user's terminal.
- **containerd.** The CRI plugin (`io.containerd.grpc.v1.cri`) is disabled in the baseline because it opened a loopback TCP listener in the guest (seen with containerd 1.7). Docker does not use it. Engine 29 stores images in containerd (overlayfs snapshotter).

## Consequences

- Isolation is simple to state and to check: no device that could carry data, apart from the disk and the console.
- All data flow is the console, which is slow and text only.
- Upgrades are explicit: pins in `image.lock.json` are updated by hand.
- We depend on vfkit and Apple's framework to implement the requested devices faithfully (see SECURITY.md).

## Limitations

- No file transfer into or out of the VM.
- No time sync; the clock drifts after host sleep.
- No console resize (set it with `stty`).
- No nested virtualization.
- arm64 only.
- Docker versions are fixed by the pins; a newer Docker needs a pin update (README, "Updating pins").
