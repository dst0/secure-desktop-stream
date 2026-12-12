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
# Exit codes: 0 converged, 1 could not converge (state left as it was), 2 bad usage.
# Test hook: SDS_VD_ROOT prefixes /sys and /lib/firmware (the EDID owner check then expects the
# caller's uid instead of root).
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

# The GPU's connector holding the override, by connector name (empty if none on this GPU).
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

matches() { # connector-dir
    [ "$(status_of "$1")" = connected ] &&
        cmp -s "$blob" "$1/edid" &&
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

clear_override() { # connector-dir-or-empty
    printf '\n' >"$param"
    if [ -n "$1" ] && [ -w "$1/status" ]; then
        printf '%s\n' detect >"$1/status"
    fi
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

existing=$(cat "$param")
active=''
active_conn=''
case $existing in
    '') ;;
    *:"$firmware")
        active=${existing%%:*}
        active_conn=$(connector_named "$active")
        if [ -z "$active_conn" ]; then
            # Our override points at a connector of another GPU (the GPU selection changed).
            printf '\n' >"$param"
            for old in "$root"/sys/class/drm/card[0-9]*-"$active"; do
                if [ -w "$old/status" ]; then
                    printf '%s\n' detect >"$old/status"
                fi
            done
            active=''
            existing=''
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
        exit 0
    fi
    if matches "$active_conn"; then
        echo "Virtual display already active: $pci/$active $mode"
        exit 0
    fi
    conn=$active_conn
else
    if monitor=$(real_monitor ''); then
        echo "A monitor is connected on $monitor; no virtual display needed"
        exit 0
    fi
    conn=$first_hdmi
fi

node=${conn##*/}
name=${node#*-}
mapping="$name:$firmware"
set -- "$root"/sys/class/drm/card[0-9]*-"$name"
if [ "$#" -ne 1 ] || [ "$(realpath "$1")" != "$(realpath "$conn")" ]; then
    echo "Display connector name $name is ambiguous; no override applied" >&2
    exit 1
fi
check_blob

restore_on_failure() {
    rc=$?
    if [ "$rc" -ne 0 ]; then
        if [ "$(cat "$param")" = "$mapping" ]; then
            printf '%s\n' "$existing" >"$param"
            printf '%s\n' detect >"$conn/status"
        fi
        echo 'Could not activate the virtual display' >&2
    fi
}
trap restore_on_failure EXIT
printf '%s\n' "$mapping" >"$param"
printf '%s\n' on-digital >"$conn/status"
settle "$conn"
printf 'Virtual display ready: %s/%s %s\n' "$pci" "$name" "$mode"
