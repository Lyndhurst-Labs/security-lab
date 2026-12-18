#!/bin/sh
# One-time baseline provisioning inside the build VM, which has no network
# device. Packages come from a local copy of signed Debian repositories that
# the host fetched and pinned; apt verifies the InRelease signatures itself.
# Docker's packages are .deb files pinned by sha256 on the host and installed
# by path. Only in resolve mode (pin time) is Docker's repository configured,
# so that apt checks its signature before the host pins anything from it.
set -eu
SEED=/run/labseed
# shellcheck source=/dev/null
. "$SEED/build.env"
: "${MODE:?}" "${NONCE:?}" "${PACKAGES:?}" "${REPOS:?}" "${DOCKER_REPO:?}" "${DOCKER_KEY:?}" \
    "${DOCKER_PACKAGES:?}" "${DOCKER_DEBS?}"
REPO=/var/lib/lab-repo
APT_OPTS="-o Acquire::By-Hash=no -o Acquire::Languages=none -o Dpkg::Options::=--force-confold"
export DEBIAN_FRONTEND=noninteractive
log() { printf 'lab-provision: %s\n' "$*"; }

log "mode=$MODE"
mkdir -p "$REPO" /root/lab-apt-orig
tar -x -f /dev/disk/by-id/virtio-labpkgs -C "$REPO" --no-same-owner --no-same-permissions
find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec mv {} /root/lab-apt-orig/ \;
[ ! -e /etc/apt/sources.list ] || mv /etc/apt/sources.list /root/lab-apt-orig/
for r in $REPOS; do
    printf 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] file:%s/%s %s main\n' \
        "$REPO" "${r%%:*}" "${r#*:}"
done > /etc/apt/sources.list.d/lab-local.list
if [ "$MODE" = resolve ]; then
    # Docker's live index: apt verifies InRelease against the pinned key, and Packages against InRelease.
    # shellcheck disable=SC2086
    set -- $DOCKER_REPO     # media directory, suite, component
    printf 'deb [arch=arm64 signed-by=%s/%s] file:%s/%s %s %s\n' "$REPO" "$DOCKER_KEY" "$REPO" "$1" "$2" "$3" \
        > /etc/apt/sources.list.d/lab-docker.list
fi
# shellcheck disable=SC2086
apt-get $APT_OPTS update

if [ "$MODE" = resolve ]; then
    # shellcheck disable=SC2086
    apt-get $APT_OPTS -qq --print-uris install --no-install-recommends $PACKAGES $DOCKER_PACKAGES > /run/lab-uris
    sed 's/^/LAB-URI /' /run/lab-uris
    echo "LAB-RESOLVE-OK $NONCE"
    exit 0
fi

debs=
for d in $DOCKER_DEBS; do debs="$debs $REPO/$d"; done
[ -n "$debs" ]
# shellcheck disable=SC2086
apt-get $APT_OPTS install -y --no-install-recommends $debs $PACKAGES
log "containerd: disabling the CRI plugin (unused by Docker; it listens on loopback TCP)"
mkdir -p /etc/containerd
printf 'version = 3\ndisabled_plugins = ["io.containerd.grpc.v1.cri"]\n' > /etc/containerd/config.toml
systemctl restart containerd docker
systemctl is-active --quiet docker

log "importing local busybox image for smoke tests"
rootfs=$(mktemp -d)
mkdir -p "$rootfs/bin"
cp "$(command -v busybox)" "$rootfs/bin/busybox"
for a in sh echo cat ls sleep true id uname; do ln -s busybox "$rootfs/bin/$a"; done
tar -C "$rootfs" -c . | docker import --change 'CMD ["/bin/sh"]' - lab/busybox:local
rm -rf "$rootfs"
out=$(docker run --rm --network none lab/busybox:local echo smoke-ok 2>&1) || true
log "docker smoke test: $out"
[ "$out" = smoke-ok ]

log "hardening"
mkdir -p /etc/systemd/system/serial-getty@hvc0.service.d
cat > /etc/systemd/system/serial-getty@hvc0.service.d/autologin.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --noclear --keep-baud 115200,57600,38400,9600 %I $TERM
EOF
printf 'kernel.printk = 1 4 1 7\n' > /etc/sysctl.d/90-lab-quiet-console.conf
touch /etc/cloud/cloud-init.disabled
systemctl mask ssh.service ssh.socket systemd-networkd-wait-online.service \
    apt-daily.timer apt-daily-upgrade.timer >/dev/null
rm -f /etc/ssh/ssh_host_*

log "removing package sources"
rm -f /etc/apt/sources.list.d/lab-local.list
printf '# Intentionally empty: this VM has no network and no package sources.\n' > /etc/apt/sources.list
apt-get clean
rm -rf /var/lib/apt/lists/* "$REPO" /root/lab-apt-orig
: > /etc/machine-id
sync
echo "LAB-PROVISION-OK $NONCE"
