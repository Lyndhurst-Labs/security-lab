#!/bin/sh
# Guest-side isolation probe, sent over the serial console by `lab verify`.
# It only reports raw observations as "F <key> <value...>" lines; the host
# decides PASS/FAIL/NOT RUN. A compromised guest can lie here, so these
# results only corroborate the host-side checks.
# usage: probe.sh NONCE
NONCE=${1:?nonce}
f() { printf 'F %s\n' "$*"; }
base() { basename "$1"; }

for d in /sys/bus/virtio/devices/*; do
    [ -r "$d/device" ] && f virtio "$(cat "$d/device")" "$(base "$(readlink "$d/driver" || echo none)")"
done
for d in /sys/bus/pci/devices/*; do
    [ -r "$d/vendor" ] && f pci "$(cat "$d/vendor")" "$(cat "$d/device")" "$(cat "$d/class")"
done
for d in /sys/class/net/*; do
    [ -e "$d" ] || continue
    if [ -e "$d/device" ]; then f netdev "$(base "$d")" 1; else f netdev "$(base "$d")" 0; fi
done
if r=$(ip -4 route show default 2>&1); then f defroute4 "$(printf '%s' "$r" | grep -c .)"; fi
if r=$(ip -6 route show default 2>&1); then f defroute6 "$(printf '%s' "$r" | grep -c .)"; fi
for a in 192.0.2.1 169.254.169.254 2001:db8::1; do
    f routeget "$a" "$(ip route get "$a" 2>&1 | head -n 1)"
done
awk '{ for (i = 7; i <= NF; i++) if ($i == "-") { print "F mount", $(i + 1), $5; break } }' /proc/self/mountinfo
for b in /sys/block/*; do
    [ -r "$b/size" ] && f block "$(base "$b")" "$(cat "$b/size")"
done
if [ -d /sys/class/virtio-ports ]; then
    n=0
    for p in /sys/class/virtio-ports/*; do
        [ -e "$p" ] || continue
        n=$((n + 1))
        f vport "$(base "$p")" "$(cat "$p/name" 2>/dev/null)"
    done
    f vportscan "$n"
fi
n=0
for e in /proc/[0-9]*/environ; do
    [ -r "$e" ] || continue
    n=$((n + 1))
    tr '\0' '\n' < "$e" 2>/dev/null \
        | grep -E '^(SSH_AUTH_SOCK|SSH_AGENT_PID|SSH_CONNECTION|AWS_[A-Z_]+|GITHUB_TOKEN|GH_TOKEN|GIT_ASKPASS|DOCKER_HOST|LAB_CANARY[A-Z0-9_]*)=' \
        | cut -d= -f1 | while read -r v; do f envhit "$(echo "$e" | cut -d/ -f3)" "$v"; done
done
f envscan "$n"
f cpus_online "$(cat /sys/devices/system/cpu/online)"
f memtotal_kb "$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)"
f dockerd "$(systemctl is-active docker 2>&1)"
if s=$(ss -Hltnp 2>&1); then
    f ss_ok 1
    printf '%s\n' "$s" | while read -r l; do [ -n "$l" ] && f tcplisten "$l"; done
fi
f dockerrun "$(timeout 60 docker run --rm --network none lab/busybox:local echo "$NONCE" 2>&1 | head -n 1)"
f end 1
