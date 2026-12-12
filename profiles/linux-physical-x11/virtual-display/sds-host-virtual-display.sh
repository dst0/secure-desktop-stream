#!/bin/sh
# Keep a 1080p screen available to X on the streaming GPU of a headless host.
#
#   sds-host-virtual-display.sh --pci DOMAIN:BUS:DEV.FN [--firmware edid/NAME.bin] [--sha256 HEX]
#
# Run at boot (sds-host-virtual-display.service) and again on every DRM hotplug event
# (sds-host-display-hotplug.service). Each run converges on one state:
#   - a real monitor is connected to the GPU: no override (an earlier override is removed);
#   - no real monitor is connected: the EDID override is active on the GPU's first HDMI connector.
# So a monitor that is present at boot and unplugged later no longer leaves X without an output.
#
# Runs are serialized with a lock. A run repeats its check until a pass changes nothing, then
# checks once more after a short pause, so an event that arrives while it runs (and that systemd
# merges into the running start job) is still handled. After the kernel refuses the override, the
# override is not tried again for a minute, so a refused override cannot turn its own hotplug
# events into a loop (delete $rundir/last-failure to retry at once).
#
# Exit codes: 0 converged, 1 could not converge (previous mapping restored), 2 bad usage.
# Test hook: SDS_VD_ROOT prefixes /sys, /lib/firmware and /run (the EDID owner check then expects
# the caller's uid instead of root).
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    echo "usage: ${0##*/} --pci DOMAIN:BUS:DEV.FN [--firmware edid/NAME.bin] [--sha256 HEX]" >&2
    exit 2
}

pci=''
firmware=edid/sds-host-1080p.bin
sha256=''
mode=1920x1080
backoff=60
while [ "$#" -gt 0 ]; do
    case $1 in
        --pci) [ "$#" -ge 2 ] || usage; pci=$2; shift 2 ;;
        --firmware) [ "$#" -ge 2 ] || usage; firmware=$2; shift 2 ;;
        --sha256) [ "$#" -ge 2 ] || usage; sha256=$2; shift 2 ;;
        *) usage ;;
    esac
done
case $pci in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f].[0-7]) ;;
    *) echo "GPU address '$pci' is not a PCI address; no virtual display" >&2; exit 2 ;;
esac
case $firmware in
    edid/*.bin) ;;
    *) echo "EDID firmware '$firmware' must be edid/<name>.bin" >&2; exit 2 ;;
esac
case $firmware in
    *..* | *[!A-Za-z0-9._/-]*) echo "EDID firmware '$firmware' has unsafe characters" >&2; exit 2 ;;
esac
case $sha256 in
    '') ;;
    *[!0-9a-f]*) echo 'EDID sha256 must be 64 lowercase hex digits' >&2; exit 2 ;;
    *) [ "${#sha256}" -eq 64 ] || { echo 'EDID sha256 must be 64 lowercase hex digits' >&2; exit 2; } ;;
esac

root=${SDS_VD_ROOT:-}
want_owner=0
[ -z "$root" ] || want_owner=$(id -u)
blob=$root/lib/firmware/$firmware
param=$root/sys/module/drm/parameters/edid_firmware
gpu=$root/sys/bus/pci/devices/$pci
rundir=$root/run/sds-host-virtual-display
failure_mark=$rundir/last-failure

# State for the exit trap: set while an override is written but not yet confirmed.
pending=0
mapping=''
conn=''
on_exit() {
    rc=$?
    if [ "$pending" = 1 ]; then
        if [ "$(cat "$param")" = "$mapping" ]; then
            printf '\n' >"$param"
            printf '%s\n' detect >"$conn/status"
        fi
        date +%s >"$failure_mark"
        echo 'Could not activate the virtual display; override removed' >&2
        [ "$rc" -ne 0 ] || rc=1
    fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP

mkdir -p "$rundir"
exec 9>"$rundir/lock"
flock 9

# The GPU's connectors appear a moment after the driver binds at boot.
tries=0
while :; do
    set -- "$gpu"/drm/card[0-9]*/card[0-9]*-HDMI-A-*
    if [ -e "$1/status" ] && [ -w "$param" ]; then
        first_hdmi=$1
        break
    fi
    tries=$((tries + 1))
    if [ "$tries" -ge 20 ]; then
        echo "GPU $pci has no HDMI output; no virtual display" >&2
        exit 1
    fi
    sleep 0.5
done

status_of() { # connector-dir
    cat "$1/status" 2>/dev/null || echo unknown
}

# This GPU's connector with the given name (empty if none).
connector_named() { # name
    for c in "$gpu"/drm/card[0-9]*/card[0-9]*-"$1"; do
        if [ -e "$c/status" ]; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 0
}

# A connected connector of this GPU other than the one holding the override.
real_monitor() { # override-connector-dir-or-empty
    for c in "$gpu"/drm/card[0-9]*/card[0-9]*-*; do
        [ -e "$c/status" ] || continue
        case ${c##*/} in *-Writeback-*) continue ;; esac
        [ "$c" != "$1" ] || continue
        if [ "$(status_of "$c")" = connected ]; then
            printf '%s\n' "${c##*/}"
            return 0
        fi
    done
    return 1
}

# sysfs reports a size of 0 for the connector's edid attribute, and cmp treats regular files of
# different sizes as different without reading them, so the EDID must be compared through a pipe.
matches() { # connector-dir
    [ "$(status_of "$1")" = connected ] &&
        cat "$1/edid" | cmp -s "$blob" - &&
        grep -Fxq "$mode" "$1/modes"
}

# The kernel applies a forced status and EDID asynchronously; give it a moment.
settle() { # connector-dir
    n=0
    while ! matches "$1"; do
        n=$((n + 1))
        [ "$n" -lt 30 ] || return 1
        sleep 0.1
    done
}

clear_override() { # connector-dir...
    printf '\n' >"$param"
    for c in "$@"; do
        if [ -w "$c/status" ]; then
            printf '%s\n' detect >"$c/status"
        fi
    done
    changed=1
}

check_blob() {
    if [ ! -f "$blob" ] || [ -L "$blob" ] || [ "$(stat -c %u:%a "$blob")" != "$want_owner:644" ]; then
        echo 'Virtual monitor EDID is missing or has unexpected permissions' >&2
        exit 1
    fi
    if [ -n "$sha256" ] && ! printf '%s  %s\n' "$sha256" "$blob" | sha256sum -c --status; then
        echo 'Virtual monitor EDID does not match its pinned sha256' >&2
        exit 1
    fi
}

recent_failure() {
    [ -f "$failure_mark" ] || return 1
    last=$(cat "$failure_mark" 2>/dev/null || echo 0)
    case $last in '' | *[!0-9]*) return 1 ;; esac
    [ $(($(date +%s) - last)) -lt "$backoff" ]
}

apply_override() { # connector-dir
    conn=$1
    node=${conn##*/}
    name=${node#*-}
    mapping="$name:$firmware"
    set -- "$root"/sys/class/drm/card[0-9]*-"$name"
    if [ "$#" -ne 1 ] || [ "$(realpath "$1")" != "$(realpath "$conn")" ]; then
        echo "Display connector name $name is ambiguous; no override applied" >&2
        exit 1
    fi
    check_blob
    if recent_failure; then
        echo "The kernel refused the override less than ${backoff}s ago; not retrying yet" >&2
        exit 1
    fi
    pending=1
    printf '%s\n' "$mapping" >"$param"
    printf '%s\n' on-digital >"$conn/status"
    settle "$conn" || exit 1
    pending=0
    rm -f "$failure_mark"
    changed=1
    printf 'Virtual display ready: %s/%s %s\n' "$pci" "$name" "$mode"
}

# One look at the state; makes at most one change and sets changed=1 when it did.
pass() {
    existing=$(cat "$param")
    active=''
    active_conn=''
    case $existing in
        '') ;;
        *,*) echo 'Existing DRM EDID mapping belongs to another configuration; leaving it in place' >&2; exit 1 ;;
        *:"$firmware")
            active=${existing%":$firmware"}
            case $active in
                '' | *[!A-Za-z0-9-]*)
                    echo 'Existing DRM EDID mapping belongs to another configuration; leaving it in place' >&2
                    exit 1
                    ;;
            esac
            active_conn=$(connector_named "$active")
            if [ -z "$active_conn" ]; then
                # Our override sits on another GPU's connector (the GPU selection changed).
                set -- "$root"/sys/class/drm/card[0-9]*-"$active"
                clear_override "$@"
                echo "Virtual display moved off $active (not on GPU $pci)"
                return 0
            fi
            ;;
        *)
            echo 'Existing DRM EDID mapping belongs to another configuration; leaving it in place' >&2
            exit 1
            ;;
    esac

    if [ -n "$active" ]; then
        if monitor=$(real_monitor "$active_conn"); then
            clear_override "$active_conn"
            echo "A monitor is connected on $monitor; virtual display removed from $active"
        elif ! matches "$active_conn"; then
            clear_override "$active_conn"
            echo "Virtual display on $active is not confirmed by the kernel; applying it again" >&2
        fi
        return 0
    fi
    if real_monitor '' >/dev/null; then
        return 0
    fi
    apply_override "$first_hdmi"
}

passes=0
quiet=0
while [ "$quiet" -lt 2 ]; do
    passes=$((passes + 1))
    if [ "$passes" -gt 8 ]; then
        echo 'Display state keeps changing; stopping after 8 passes' >&2
        break
    fi
    changed=0
    pass
    if [ "$changed" = 1 ]; then
        quiet=0
    else
        quiet=$((quiet + 1))
        # Recheck once after a pause: hotplug events that arrive while this run holds the start
        # job are merged into it by systemd and would otherwise be lost.
        [ "$quiet" -ge 2 ] || sleep 0.5
    fi
done

existing=$(cat "$param")
if [ -n "$existing" ]; then
    echo "State: virtual display on ${existing%%:*} ($pci)"
elif monitor=$(real_monitor ''); then
    echo "State: monitor connected on $monitor; no virtual display"
else
    echo "State: no screen on GPU $pci" >&2
    exit 1
fi
