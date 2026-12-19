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
CRED_VARS='^(SSH_AUTH_SOCK|SSH_AGENT_PID|SSH_CONNECTION|AWS_[A-Z_]+|GITHUB_TOKEN|GH_TOKEN|GIT_ASKPASS|DOCKER_HOST|LAB_CANARY[A-Z0-9_]*)='
# no_environment STATFILE: true if /proc/<pid>/stat shows a process that has no
# environment to read: a kernel thread (PF_KTHREAD, 0x200000 in the flags
# field), one that is exiting (PF_EXITING, 0x4) or a zombie. The kernel refuses
# to open the environ file of such a process although the file exists. The
# fields are taken after the last ") ", so a process name cannot forge them.
no_environment() {
    st=$(cat "$1" 2>/dev/null) || return 1
    read -r state _ _ _ _ _ flags _ <<EOF
${st##*) }
EOF
    case $flags in '' | *[!0-9]*) return 1 ;; esac
    [ "$state" = Z ] || [ $((flags & 2097156)) -ne 0 ]
}

# creds ROOT: search every process environment under ROOT (/proc) in one pass.
# Only a NUL starts a record (a value may hold newlines, which tr makes spaces),
# so a name is matched only at a record's start, and only names are printed.
# "F envhit <pid> <VAR>" per credential-like variable, as soon as it is seen;
# "F envscan <n>" for the environments actually read; "F envhit_n <hits>" only
# if every environment that exists could be read and searched. Kernel threads,
# zombies and processes that exit during the scan have none and are skipped.
# Any other environment that cannot be read, or a failing tr, grep or cut, is a
# failure: the count is then withheld, so the host reports NOT RUN, or FAIL if
# a hit was seen anyway.
creds() {
    scanned=0
    hits=0
    complete=1
    for e in "$1"/[0-9]*/environ; do
        p=${e%/environ}
        p=${p##*/}
        if vars=$( { tr '\n\0' ' \n' < "$e"; } 2>/dev/null ); then
            scanned=$((scanned + 1))
            # grep exits 0 on a hit and 1 on none; anything else is a failure.
            # -a: values with odd bytes must not turn the answer into "Binary file matches".
            found=$(printf '%s\n' "$vars" | LC_ALL=C grep -a -E "$CRED_VARS") || [ $? -eq 1 ] || complete=0
            names=$(printf '%s\n' "$found" | cut -d= -f1) || complete=0
            for v in $names; do
                hits=$((hits + 1))
                f envhit "$p" "$v"
            done
        elif no_environment "${e%/environ}/stat"; then
            :                       # nothing to read
        elif [ -e "$e" ]; then
            complete=0              # still there, and it should have been readable
        fi
    done
    [ "$complete" -eq 1 ] && f envhit_n "$hits"
    f envscan "$scanned"
}

# ---- report: everything above only defines functions (the unit tests run them)
list virtio virtio
list pci pci
list netdev netdev
if r=$(ip -4 route show default 2>&1); then f defroute4 "$(printf '%s' "$r" | grep -c .)"; fi
if r=$(ip -6 route show default 2>&1); then f defroute6 "$(printf '%s' "$r" | grep -c .)"; fi
list routeget routeget
list mount mounts
list block block
list vport vports
creds /proc
f cpus_online "$(cat /sys/devices/system/cpu/online)"
f memtotal_kb "$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)"
f dockerd "$(systemctl is-active docker 2>&1)"
if list tcplisten ss -Hltnp 2>/dev/null; then f ss_ok 1; else f ss_ok 0; fi
f dockerrun "$(timeout 60 docker run --rm --network none lab/busybox:local echo "$NONCE" 2>&1 | head -n 1)"
f end 1
