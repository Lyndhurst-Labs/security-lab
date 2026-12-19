#!/bin/sh
# Guest-side isolation probe, sent over the serial console by `lab verify`.
# It only reports raw observations as "F <key> <value...>" lines; the host
# decides PASS/FAIL/NOT RUN. A compromised guest can lie here, so these
# results only corroborate the host-side checks.
# Each list ends with "F <key>_n <count>", printed only if its scan succeeded,
# so the host can tell an empty list from a failed scan or lines lost on the
# console.
# usage: probe.sh NONCE
NONCE=${1:?nonce}
f() { printf 'F %s\n' "$*"; }
base() { basename "$1"; }
# list KEY CMD...: if CMD succeeds, "F KEY <line>" per non-empty output line,
# then "F KEY_n <count>". If CMD fails, nothing at all, and list fails.
list() {
    k=$1
    shift
    out=$("$@") || return 1
    printf '%s\n' "$out" | {
        n=0
        while IFS= read -r l; do
            [ -n "$l" ] || continue
            n=$((n + 1))
            f "$k" "$l"
        done
        f "${k}_n" "$n"
    }
}

virtio() {
    for d in /sys/bus/virtio/devices/*; do
        [ -e "$d" ] || continue
        id=$(cat "$d/device") || return 1
        drv=$(readlink "$d/driver") || drv=none
        echo "$id $(base "$drv")"
    done
}
pci() {
    for d in /sys/bus/pci/devices/*; do
        [ -e "$d" ] || continue
        { v=$(cat "$d/vendor") && dv=$(cat "$d/device") && c=$(cat "$d/class"); } || return 1
        echo "$v $dv $c"
    done
}
netdev() {
    for d in /sys/class/net/*; do
        [ -e "$d" ] || continue
        if [ -e "$d/device" ]; then echo "$(base "$d") 1"; else echo "$(base "$d") 0"; fi
    done
}
routeget() {
    for a in 192.0.2.1 169.254.169.254 2001:db8::1; do
        echo "$a $(ip route get "$a" 2>&1 | head -n 1)"
    done
}
mounts() {
    awk '{ for (i = 7; i <= NF; i++) if ($i == "-") { print $(i + 1), $5; break } }' /proc/self/mountinfo
}
block() {
    for b in /sys/block/*; do
        [ -e "$b" ] || continue
        s=$(cat "$b/size") || return 1
        echo "$(base "$b") $s"
    done
}
vports() {
    [ -d /sys/class/virtio-ports ] || return 1
    for p in /sys/class/virtio-ports/*; do
        [ -e "$p" ] || continue
        echo "$(base "$p") $(cat "$p/name" 2>/dev/null)"
    done
}
envhits() {
    for e in /proc/[0-9]*/environ; do
        [ -r "$e" ] || continue
        p=${e#/proc/}
        tr '\0' '\n' < "$e" 2>/dev/null \
            | grep -E '^(SSH_AUTH_SOCK|SSH_AGENT_PID|SSH_CONNECTION|AWS_[A-Z_]+|GITHUB_TOKEN|GH_TOKEN|GIT_ASKPASS|DOCKER_HOST|LAB_CANARY[A-Z0-9_]*)=' \
            | cut -d= -f1 | sed "s|^|${p%/environ} |"
    done
}

list virtio virtio
list pci pci
list netdev netdev
if r=$(ip -4 route show default 2>&1); then f defroute4 "$(printf '%s' "$r" | grep -c .)"; fi
if r=$(ip -6 route show default 2>&1); then f defroute6 "$(printf '%s' "$r" | grep -c .)"; fi
list routeget routeget
list mount mounts
list block block
list vport vports
list envhit envhits
n=0
for e in /proc/[0-9]*/environ; do
    [ -r "$e" ] && n=$((n + 1))
done
f envscan "$n"
f cpus_online "$(cat /sys/devices/system/cpu/online)"
f memtotal_kb "$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)"
f dockerd "$(systemctl is-active docker 2>&1)"
if list tcplisten ss -Hltnp 2>/dev/null; then f ss_ok 1; else f ss_ok 0; fi
f dockerrun "$(timeout 60 docker run --rm --network none lab/busybox:local echo "$NONCE" 2>&1 | head -n 1)"
f end 1
