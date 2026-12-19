# ARTEX compatibility with this VM

Text-only review of `BaaRai/ARTEX` at commit `9c5069c6534391fd9ee656457cd8d53c6e9aa185` (branch `main`) on 2026-12-17. Files were read through the GitHub API and base-image manifests through the public registry endpoint (no layers pulled). **Nothing was cloned, installed, built, pulled or run. No ARTEX code was fetched for or run in the VM.** Citations are `path:line` at that commit. "Inference" marks conclusions that are not repo statements.

Target: Debian 13 arm64 guest, Docker Engine 29.10.2 (Docker's own packages, since 2026-12-18; before that Debian's 26.1.5), containerd 2.4.3, Compose 5.8.1, buildx 0.39.1, 4 vCPU / 8 GiB / 32 GiB, no network device, serial console only.

## Measured in this guest (generic Docker and kernel commands only; nothing from ARTEX)

2026-12-18, Engine 29.10.2 baseline:

- `docker version`: client and server 29.10.2, API 1.57 (server minimum 1.40), containerd v2.4.3, runc 1.5.3, docker-init 0.19.0, linux/arm64. `docker compose version`: v5.8.1. `docker buildx version`: v0.39.1.
- `docker info`: storage driver `overlayfs` with `driver-type: io.containerd.snapshotter.v1` (the containerd image store), cgroup version 2, cgroup driver systemd.
- No TCP listener from dockerd or containerd (`ss -ltnp`). `ctr plugins ls` does not list the CRI gRPC plugin (`io.containerd.grpc.v1.cri`); the `io.containerd.cri.v1` images and runtime plugins are loaded.
- `docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated` succeeds. `docker network inspect` records the option, and the IPAM config has a subnet (172.18.0.0/16) but no gateway. `ip -4 addr show` on the bridge shows no IPv4 address. The same with `-o com.docker.network.bridge.inhibit_ipv4=true` added: succeeds, both options recorded, no gateway, no bridge IPv4 address.
- Negative control: `gateway_mode_ipv4=bogus` is rejected: `failed to parse com.docker.network.bridge.gateway_mode_ipv4 value: bogus (unknown gateway mode bogus)`. The engine now parses the option, where 26.1.5 accepted `isolated` silently.
- Reachability, with a `lab/busybox:local` container on each network. On both isolated variants there is no gateway to ping: the container itself is given the subnet's first address (172.18.0.1), and its only route is the on-link subnet. From the guest's root namespace, `ip route get` to that container answers "Network is unreachable" and ping fails. Control (plain `--internal`): the bridge has 172.18.0.1, the container pings it, and the guest pings the container.
- The test networks were removed afterwards.

2026-12-17, Engine 26.1.5 baseline (superseded):

- Kernel 6.12.121. Landlock is listed as active ("landlock: Up and running"). The ABI version was not queried. The kernel and image are unchanged in the 2026-12-18 baseline.
- Free space about 30 GiB of the default 32 GiB disk; about 7.5 GiB of 8 GiB RAM available; no `/dev/kvm`.
- Docker 26.1.5 **accepted** `gateway_mode_ipv4=isolated` together with `inhibit_ipv4=true` on an internal bridge, with no error, and recorded both options. In that test the bridge had no IPv4 address. Docker documents `isolated` mode as new in Engine 28, so 26.1.5 should be assumed not to implement it (inference).

## Summary

| Area | Finding | Impact here | Status |
|---|---|---|---|
| ARM64 | Dockerfiles select arm64 builds and checksums; base images and the four main GHCR images (0.7.1, 0.7.2) list linux/arm64 | Native | ok |
| Docker version | Docs require Engine 28+ for task networks; guest has 29.10.2, which parses the gateway mode and applies `isolated` (measured with generic commands) | Requirement met; not tested with ARTEX itself | ok |
| Build egress | Source build downloads npm, Go modules, apt, pip, GitHub releases, Chromium | Cannot build in the guest | blocker |
| Runtime egress | LLM API is required for exploration; scans need targets | Autonomous testing cannot run offline | blocker |
| Docker socket | Mounted into the runner only; root-equivalent on the Docker host | Contained by the VM boundary only | needs work |
| Privileges | Workers, proxies, MCP containers: non-root, read-only, cap-drop ALL, no-new-privileges | Acceptable inside the guest | ok |
| Management | Console `:8787`, recording proxy `:8788` on loopback; runner API `:8789` internal | Reachable only inside the guest; no browser on a serial console | needs work |
| Secrets | Placeholder DB password; setup token in logs | Use dummy values | ok |
| Resources | Worker 2 GiB / 2 CPUs default, plus panel, runner, Postgres, proxy | Fits 8 GiB for 1-2 workers (inference) | needs work |
| Images | Compose `build:` entries need source | Needs `docker save` tarballs | needs work |
| Install scripts | `install.sh` can run `curl https://get.docker.com \| sh` and `sudo` | Must not be used | needs work |
| Agent-directed text | None found | n/a | ok |

## What it is

Self-hosted AI penetration-testing system, model-agnostic, described as a community continuation of another project (`README.md:41-43`). Go with a Next.js UI (`Dockerfile:16-24`), AGPL-3.0 (`LICENSE`). Created 2026-10-08, release v0.7.2 on 2026-12-14, about 45k stars, about 208 open issues, pushed daily; pin a release tag or commit. Components: panel, `artex-runner`, per-task worker and egress-proxy containers, PostgreSQL 16, optional JEPA sidecar, Ghidra, MCP-REA images.

## ARM64

- Digest-pinned base images publish linux/arm64: `postgres:16-alpine`, `node:22-bookworm-slim`, `golang:1.26.12-bookworm`, `debian:bookworm-slim`, `python:3.12-slim-bookworm`, `eclipse-temurin:21-jdk-jammy`, `node:24.22.1-bookworm-slim` (`docker-compose.yml:12`; `Dockerfile:16,31,75,166`; `Dockerfile.mcp-rea:20,22`).
- Third-party tool downloads carry separate amd64 and arm64 SHA-256 values (`Dockerfile:77-94,190-197`). Go components cross-compile per `$TARGETARCH` (`Dockerfile.runner:12-39`, `Dockerfile.egress-proxy:10-38`).
- Gaps stated in the repo: Android platform-tools are amd64 only, with an arm64 shim (`Dockerfile.worker:107-112`, `Dockerfile.mcp-rea:34-39`). Chrome and retirejs are patched for arm64 (`Dockerfile:261-278`).
- GHCR manifests for `artex`, `artex-runner`, `artex-worker`, `artex-egress-proxy` at 0.7.1 and 0.7.2 list amd64 and arm64 (`docker-compose.ghcr.yml:45,131,209,213`). Not checked: `artex-jepa` and MCP-REA images, Playwright Chromium on arm64, JEPA PyTorch wheels (`Dockerfile.jepa:20-23`), and whether the arm64 images run correctly.

## Docker requirements

- `INSTALL.md:10,15` says Engine 24+, Compose v2, buildx. `docs/SANDBOX.md:29-31` and `docker-compose.jepa.yml:7-8,144-145` say task bridges need Engine 28+ and that setup stops if the daemon rejects the isolation or a legacy bridge lacks it.
- The runner creates each task network with `com.docker.network.bridge.gateway_mode_ipv4=isolated`, `gateway_mode_ipv6=isolated` and `inhibit_ipv4=true` (`sandbox/docker.go:457-459,511-512`), and refuses to attach a worker to an existing task network lacking them (`sandbox/docker.go:489-491`). That check compares the recorded option strings.
- **Silent weakening risk, resolved by the Engine 29 baseline.** Engine 26.1.5 accepted and recorded these options silently (measured above), so the runner's check would likely have passed with weaker isolation than ARTEX documents. No fallback, version check or environment switch was found in `sandbox/docker.go`. Engine 29.10.2 rejects an unknown gateway mode and, with `isolated`, leaves the bridge without an IPv4 address and the guest without a route to the container (measured above). That this is the behavior ARTEX expects is inference. `gateway_mode_ipv6` was not measured.
- **Engine 28+ in the baseline: done** (29.10.2, 2026-12-18).
- No minimum Compose version is stated (`install.sh:91-113`); not verified against 5.8.1.
- Stack: long-running `postgres`, `artex`, `artex-runner`; build-only `artex-worker`, `artex-egress-proxy` instantiated per task, each with a per-task network (`docker-compose.yml:10-233`; `docs/SANDBOX.md:21-37`). Named networks: `runner-net` and `capture-net` (internal), `egress-net` (bridge) (`docker-compose.yml:235-244`). The build-only images must be built first (`INSTALL.md:61-63`).
- The Docker socket is mounted into `artex-runner` only (`docker-compose.yml:162`; `docs/SANDBOX.md:14-17`). Whoever can speak to it can start a privileged container with the filesystem bind-mounted, whatever `cap_drop` says. The runner code does not do this; a compromised runner could. Here the Docker host is the guest, so the VM boundary is the only containment.

## Container privileges

- Runner: `cap_drop: ALL`, `cap_add: CHOWN`, `no-new-privileges` (`docker-compose.yml:150-155`). Panel: `no-new-privileges`, agent processes run as an executor UID, binds `./data`, `./keys`, `./skills` (`docker-compose.yml:45-48,131-137`); it starts as root and drops (`Dockerfile:317-321`).
- Worker (`sandbox/docker.go:1602-1635`): user 10001, read-only rootfs, cap-drop ALL, no-new-privileges, pids 512, 2 GiB, 2 CPUs, tmpfs on `/tmp` (noexec,nosuid), one `/workspace` bind plus operator extra binds, internal task network. Matches `docs/SANDBOX.md:21-30`. Landlock filesystem policy is `enforce` by default and degrades with a warning if unsupported (`docker-compose.yml:193-197`).
- Egress proxy (`sandbox/docker.go:1503-1521`) and MCP containers (`sandbox/docker_mcp.go:153-161`): same pattern; the proxy also joins `egress-net`.
- Not set in these specs: `Privileged`, `CapAdd`, `PidMode`, host `NetworkMode`, the Docker socket, `UsernsMode`. No custom seccomp or AppArmor profile; Docker defaults apply.
- Optional and off by default: `/dev/kvm` passthrough (`docker-compose.yml:201-202`), extra binds (`:178-183`), interactive shell (`:122`). `docker-compose.egress.yml` uses `network_mode: host` with `cap_add` (`:20-21`); do not use it.
- Not read: the runner's HTTP handlers and extra-bind validation.

## Networking and management

- Build time needs npm, Go proxy, apt, PyPI, GitHub, nodejs.org and Playwright downloads (`Dockerfile:22-24,31-34,115-157,199,304-310`).
- Run time needs an LLM API for exploration (`INSTALL.md:3-4,25-26`). Other optional egress: OTLP, notifications, S3, GitHub release check (off by default: `.env.example:262-265`).
- Local models are supported (`docker-compose.yml:78`; `SECURITY.md:48-50`). `docs/local-models.md:5-29` describes a 27B model needing 5 slots of 128K context, with runs of 2 to 6+ hours; that does not fit an 8 GiB guest (inference).
- Console `:8787` and proxy `:8788` bind `127.0.0.1` by default (`docker-compose.yml:125-127`); the runner API `:8789` is internal and token-authenticated (`docs/SANDBOX.md:15-19`). The first-run setup token is printed to container logs (`INSTALL.md:40-45`). Driving the UI from a serial console would need an in-guest text browser or `curl` (inference). Do not set `ARTEX_BIND_ADDR=0.0.0.0`.

## Runtime dependencies, resources, secrets

- Worker image bundles nuclei, httpx, subfinder, katana, ffuf, dalfox, sqlmap, bbot, Chromium, frida (`Dockerfile:77-96,258-310`). Optional JEPA runs with `network_mode: none` (`docker-compose.jepa.yml:86`).
- Landlock needs Linux 5.13+; ABI 3+ is recommended, and `ARTEX_LANDLOCK=required` fails closed (`docs/LANDLOCK.md:97-125`). The runner reports `landlock_abi` in `GET /v1/health` (`:145-152`); check there.
- Worker defaults 2 GiB, 2 CPUs, configurable 512-32768 MiB (`docs/SANDBOX.md:22-23,266-270`); about 50,000 tokens per worker (`.env.example:254-255`). Image sizes, total minimums and Postgres sizing are not documented. A 32 GiB disk holds images and a few tasks but is tight once traffic blobs accumulate (inference).
- Secrets: `POSTGRES_PASSWORD`, `ARTEX_RUNNER_TOKEN` (compose refuses empty), LLM keys, optional `ARTEX_SECRET_KEY` (`docker-compose.yml:15,69,72-73,85,124`). They live in a plain-text `.env`; DB secrets are encrypted with `keys/secret.key` (`docker-compose.yml:84-85,132-134`). `.env.example:18` ships a placeholder password. CI, scripts and tests were not audited for secrets.

## Scripts (read as text)

- `install.sh` runs `curl -fsSL https://get.docker.com | sh` if Docker is missing (`:145-152`), otherwise `sudo apt-get`, `usermod`, `systemctl` and `rm` on Docker apt sources (`:120,157-187`), and edits `.env` with `sed -i` (`:317-326`).
- `update.sh` runs `git pull --ff-only` and rebuilds (`:82-92,231-269`). `build.sh` runs `npm ci`, `go build` (`:125-139,242`). `start.sh` is a restart loop with no network calls (`:5-12,72-74`).
- None of these should run in the guest. Use prebuilt images and a hand-written compose file.

## Additional work for a later controlled evaluation

In order:

1. **Explicit human approval.** Nothing from ARTEX is fetched, built or run until then.
2. **Engine 28+ in the baseline: done** 2026-12-18. Engine 29.10.2 from Docker's repository, pinned and verified (SECURITY.md), with all 21 verify checks passing.
3. **A read-only, host-verified media import path.** This is a new device type, so it needs its own allowlist entry, host and guest checks, and positive controls (AGENTS.md).
4. **Pinned arm64 images as tarballs.** On a trusted host: check out a release tag, build or pull arm64 images, `docker save`, record digests; `docker load` in the guest and compare. Include `artex-worker:local` and `artex-egress-proxy:local` (`docker-compose.yml:176-177`) and a trimmed compose file based on `docker-compose.ghcr.yml`.
5. **A stub model endpoint and a synthetic target inside the guest.** Scope configuration must exclude everything else.
6. **Dummy secrets** for the database, runner token and LLM key; leave `ARTEX_UPDATE_CHECK`, OTLP and S3 unset.
7. **Driving the UI from the console** (text browser or `curl`), with no port forwarding.

Open questions: arm64 behavior of JEPA and MCP-REA images, runner behavior when `egress-net` has no route, whether `docker compose up` starts without a registry, whether `docker load` of tarballs saved elsewhere behaves as expected with the containerd image store, and the real disk footprint.
