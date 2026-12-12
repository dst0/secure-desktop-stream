#!/bin/sh
# After a display hotplug, let the running X session pick up the new output.
#
#   sds-host-display-refresh.sh --x-env FILE
#
# FILE is the session's environment file (DISPLAY= and XAUTHORITY= lines), written by the desktop
# session for Sunshine. When it is absent there is no X session (for example the host streams a
# private Wayland desktop) and nothing is done. Otherwise `xrandr --auto` runs as the file's owner:
# it enables outputs that became connected (the virtual monitor) and disables the ones that went
# away (an unplugged monitor), which X does not do on its own.
#
# Exit codes: 0 done or nothing to do, 1 refused or failed, 2 bad usage.
# Test hook: with SDS_VD_ROOT set, SDS_VD_SETPRIV and SDS_VD_XRANDR replace the two commands and
# any session uid is accepted.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    echo "usage: ${0##*/} --x-env FILE" >&2
    exit 2
}

env_file=''
while [ "$#" -gt 0 ]; do
    case $1 in
        --x-env) [ "$#" -ge 2 ] || usage; env_file=$2; shift 2 ;;
        *) usage ;;
    esac
done
case $env_file in
    /*) ;;
    *) usage ;;
esac

setpriv=/usr/bin/setpriv
xrandr=/usr/bin/xrandr
min_uid=1000
if [ -n "${SDS_VD_ROOT:-}" ]; then
    setpriv=${SDS_VD_SETPRIV:-$setpriv}
    xrandr=${SDS_VD_XRANDR:-$xrandr}
    min_uid=0
fi

if [ ! -e "$env_file" ]; then
    echo "No X session ($env_file is absent); nothing to refresh"
    exit 0
fi
if [ ! -f "$env_file" ] || [ -L "$env_file" ]; then
    echo "Refusing $env_file: not a regular file" >&2
    exit 1
fi
uid=$(stat -c %u "$env_file")
if [ "$uid" -lt "$min_uid" ]; then
    echo "Refusing $env_file: owned by a system account" >&2
    exit 1
fi
# The session user's primary group from the account database, not the file's group.
gid=$(getent passwd "$uid" | cut -d: -f4)
case $gid in
    '' | *[!0-9]*) echo "Refusing $env_file: its owner has no account" >&2; exit 1 ;;
esac

value_of() { # key
    sed -n "s/^$1=//p" "$env_file" | head -n 1
}
x_display=$(value_of DISPLAY)
x_auth=$(value_of XAUTHORITY)
case $x_display in
    :[0-9] | :[0-9][0-9] | :[0-9].[0-9] | :[0-9][0-9].[0-9]) ;;
    *) echo "Refusing $env_file: DISPLAY is not a local X display" >&2; exit 1 ;;
esac
case $x_auth in
    /*) ;;
    *) echo "Refusing $env_file: XAUTHORITY is not an absolute path" >&2; exit 1 ;;
esac
case $x_auth in
    *..* | *[!A-Za-z0-9._/:-]*) echo "Refusing $env_file: XAUTHORITY has unsafe characters" >&2; exit 1 ;;
esac
if [ ! -f "$x_auth" ] || [ -L "$x_auth" ] || [ "$(stat -c %u "$x_auth")" != "$uid" ]; then
    echo "Refusing $env_file: XAUTHORITY is not a regular file of the session user" >&2
    exit 1
fi

"$setpriv" --reuid="$uid" --regid="$gid" --clear-groups -- \
    /usr/bin/env -i PATH=/usr/bin:/bin DISPLAY="$x_display" XAUTHORITY="$x_auth" "$xrandr" --auto
echo "X outputs refreshed on $x_display"
