# Security

## Threat model

Software in the guest is assumed to be hostile, including after it gets root in the guest. The goal is that it cannot reach the host, other machines, credentials or the network. Out of scope: malware already running as the same user on the host (see residual risks), and anything a human chooses to copy out of the VM.

The design removes capabilities instead of filtering them: the VM is started with exactly three devices (disk, serial console, random number generator), so there is nothing to misconfigure at runtime. Then `make verify` checks that this is what is actually running.

## Requirements and how they are enforced

| Requirement | Enforcement | Observed by |
|---|---|---|
| No host mounts or shared directories | No virtio-fs or other share device on the vfkit command line | `H-DEVICES`, `H-ARGV`, `H-FILES`; `G-VIRTIO`, `G-MOUNTS`; e2e virtio-fs control |
| No Docker socket from the host | No device or socket connects guest and host; Docker runs inside the guest only | `H-SOCKETS`, `G-VSOCK`, `G-DOCKERD` |
| No SSH agent forwarding | No SSH, no network; `ssh.service` masked in the baseline; vfkit has no `SSH_AUTH_SOCK` | `H-ENV`, `G-CREDS` |
| No clipboard sharing | No SPICE or other clipboard device. The shell's output filter drops OSC 52 and every other string sequence | `H-DEVICES`, `G-PORTS`; `FilterTests` |
| No inherited environment or credentials | vfkit starts with `PATH` only; nothing is passed to the guest at boot | `H-ENV`, `G-CREDS`; e2e canary test |
| No port forwarding or management interface | vfkit's REST API is not enabled (no argument turns it on, and unknown arguments fail the allowlist) | `H-ARGV`, `H-DEVICES`, `H-SOCKETS` |
| No access to host services, LAN, VPN, cloud metadata | No network device exists | `G-NETDEV`, `G-PCI`, `G-ROUTES`, `H-SOCKETS` |
| No external network | Same | Same; e2e NIC control |
| IPv4 and IPv6 isolation enforced outside guest control | There is no NIC device, so nothing in the guest can create one, by any driver or setting | `H-DEVICES`, `H-ARGV`; `G-VIRTIO`, `G-NETDEV` |
| Explicit CPU, memory, disk limits | `--cpus`, `--memory` and a fixed-size raw disk set by `lab.json` | `H-LIMITS`, `H-DISK`; `G-CPU`, `G-MEM`, `G-BLOCK`; e2e CPU, memory and disk tests |
| Drift and unsupported controls detected | Running command line is compared with the one rendered from current config and with an allowlist | `H-ARGV`, `H-DEVICES`; e2e drift test |

Check ids are defined in `labvm/verify.py`; tests are in `tests/`.

## Trust chain of inputs

Acquisition happens on the host, before the guest exists.

- **vfkit**: downloaded over HTTPS, accepted only if its sha256 equals the pin and `codesign` accepts it against the pinned Developer ID team. Both are re-checked at every start (`H-BINARY`).
- **Debian image**: pinned SHA-512 of the cloud image. The pin was taken over HTTPS from the upstream site, so it is trust on first use: upstream publishes no signature file at that path.
- **Debian packages**: each `.deb` is pinned by sha256, and apt inside the network-less build VM also verifies the `InRelease` signatures of the Debian and Debian-security snapshot repositories, using the keyring already in the image. The repositories are frozen snapshots, so `check-valid-until=no` is set and freshness is not enforced.
- **Docker packages**: Docker Engine, CLI, containerd, Compose and buildx come from Docker's own apt repository (`download.docker.com`), so Docker Inc. is a trusted supplier. Docker's index changes with every release and cannot be pinned, so its signature is checked at pin time: `make lock-packages` gives the network-less resolve VM Docker's current `InRelease` and `Packages`, and apt there verifies them against Docker's signing key, which is pinned by sha256 in the lock (fingerprint recorded). The host then pins each Docker `.deb` by the sha256 from that verified index. At build time only that sha256 is checked; no Docker index or signature is used. The key itself was taken over HTTPS, trust on first use. When it was pinned, its fingerprint matched the copy of Docker's release key on keyserver.ubuntu.com, which dates from 2017.
- **Baseline**: the build VM has no network device. It receives a seed ISO and a package tar as extra disks. The finished disk is stored read-only with a content digest (`lab-sparse-sha256-v1`, a hash over size and data extents, not a plain sha256) that is checked before every create, reset and start.

Provisioning is never done by weakening isolation. If a package is missing, the answer is to pin it, not to add a network.

## What verification proves

- Host checks examine the running vfkit process: its executable, its argument list, its open files and sockets, and its environment. They prove what was requested from vfkit and that the process holds no network or unexpected file resources.
- `H-FILES` and `H-SOCKETS` pass only on a complete listing of vfkit and the VM XPC process: lsof exited 0 with nothing on stderr, and entries that are always open are present (vfkit's executable, working directory and log; the XPC process's executable and the instance disk). Anything less is `NOT RUN`, unless the rows it did list already show a violation, which is `FAIL`.
- Finding processes is held to the same standard. If `ps` fails, or `lsof` cannot show which processes hold the disk (the lab holds the disk open itself while asking, and requires its own pid in the answer), or a lab vfkit's command line cannot be read, `start`, `stop`, `status` and `verify` report an error. They never conclude that nothing is running.
- They do not prove how Virtualization.framework maps arguments to devices internally. That trust sits in vfkit and Apple's framework.
- Guest checks (`G-*`) come from the guest. Guest root can make them say anything. A guest check can fail, which is useful, but a guest PASS is corroboration only.
- Guest observations are checked for form, not trusted for content. Each list the probe reports ends with a count printed after its scan finished. The credential scan reports how many process environments it actually read, and withholds its count if one could not be read or searched. It matches variable names only at the NUL boundaries between environment entries, so a newline inside a value can neither produce a hit nor hide one, and it prints variable names, never values. A guest check is `FAIL` if well-formed data shows a violation; otherwise it is `NOT RUN` if anything it needs is missing, malformed, duplicated where one value is expected, or a list whose row count does not match; `PASS` needs complete, clean data.
- A check that cannot observe is `NOT RUN`, which fails verification (exit 2). Without a recorded VM every check is `NOT RUN`, even if an unrecorded one is running. `make start` stops the VM unless all 21 checks PASS. It also stops it on every other way out before verification has succeeded: an error, a failed write to its output, or SIGINT, SIGTERM or SIGHUP. From the first signal on, further signals are ignored so the cleanup can finish. This covers only a VM that the same `make start` launched; a VM that was already running is verified but never stopped, whatever the result. A verification result holds for the moment it was taken. It is printed, not stored, and `make status` does not report one.
- Positive controls: `make test-e2e` boots deliberately broken VMs (a NIC on a dead-end unix socket, a virtio-fs share, a vsock device, an extra disk) through a test-only hook that the CLI, environment and `lab.json` cannot reach. It requires verify to fail on both host and guest checks for each. It also plants a canary variable in the guest and requires `G-CREDS` to fail. A check that has never been seen to fail is not trusted.

## Residual risks

- Hypervisor escape: a bug in Virtualization.framework, vfkit or the macOS kernel could let guest root out. Keep macOS updated.
- vfkit is trusted to map its arguments to devices faithfully. Verify sees its argv, open files and sockets, not Apple's internal configuration.
- CPU side channels between guest and host are not addressed.
- Guest-side checks can be forged by guest root.
- Three cases can leave a VM that `make start` launched running unverified: SIGKILL of the `lab` command, a crash of the Python interpreter, or a failure of the cleanup itself (vfkit does not exit, or the processes cannot be listed), which is reported as an error. Nothing records that such a VM is unverified. If its launch was recorded, `make status` shows it as `running`, the same as a verified VM; otherwise it shows `NOT STOPPED` and `make start` refuses the instance. `make stop` recovers it (README, "After an interrupted start").
- The guest can fill its disk limit on the host and use its CPU quota. Limits bound the damage; they do not prevent it.
- The guest packages are frozen and will age. Pins need updating (README, "Updating pins").
- A compromise of Docker's signing key or release process would reach the guest at the next pin update.
- The baseline is not bit-for-bit reproducible (build timestamps, machine state). Inputs are pinned; output is digest-recorded, not rebuilt identically.
- Terminal-emulator bugs may be reachable through the escape sequences the filter allows (cursor movement, erase, colors, alternate screen).
- Other processes of the same user can open the console pty and read or change `.lab/`.
- Destroyed disks are deleted, not securely erased. Backups such as Time Machine may capture `.lab/`; exclude it.

## Operating advice

- Never mount or open a guest disk image on the host.
- Do not paste secrets into the console. The guest is hostile.
- Run `make reset` between evaluations. A reset that did not finish leaves the instance marked: `make start` refuses it and `make status` shows `INCOMPLETE RESET` until a reset completes.
- Treat anything copied out of the VM as hostile.
- Keep macOS updated.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository if it is enabled. Otherwise contact the maintainers through the Lyndhurst Labs organization on GitHub. Please do not open a public issue for an isolation bypass.
