#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${RUNTIME_DIRECTORY:?start through systemd wayland service}"
[[ -d "$RUNTIME_DIRECTORY" && ! -L "$RUNTIME_DIRECTORY" && "$(stat -c %u:%a "$RUNTIME_DIRECTORY")" == "$UID:700" ]]

MODE=${SDS_RESOLUTION:-1920x1080}
if ! [[ "$MODE" =~ ^[0-9]{3,4}x[0-9]{3,4}$ ]]; then
    printf 'Invalid SDS_RESOLUTION: %s\n' "$MODE" >&2
    exit 1
fi
INSTANCE=${SDS_INSTANCE:-sds-host}
case "$INSTANCE" in
    *[!a-z0-9-]*|''|-*) printf 'Invalid SDS_INSTANCE: %s\n' "$INSTANCE" >&2; exit 1 ;;
esac

if [[ -n "${SDS_RENDER_DEVICE:-}" ]]; then
    export WLR_RENDER_DRM_DEVICE="$SDS_RENDER_DEVICE"
fi

notify_sock=${NOTIFY_SOCKET:-}
unset NOTIFY_SOCKET
pids=()
cleanup() {
    trap - EXIT
    if ((${#pids[@]})); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 143' TERM INT

export XDG_RUNTIME_DIR="$RUNTIME_DIRECTORY"
export WLR_BACKENDS=headless
export WLR_HEADLESS_OUTPUTS=1
export WLR_RENDERER=gles2

startup_sh="$RUNTIME_DIRECTORY/startup.sh"
cat > "$startup_sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$WAYLAND_DISPLAY" > "$XDG_RUNTIME_DIR/display_name"
EOF
chmod 0700 "$startup_sh"

rm -f "$RUNTIME_DIRECTORY/display_name" "$RUNTIME_DIRECTORY/wayland-0" "$RUNTIME_DIRECTORY/wayland-0.lock"
/usr/bin/labwc -s "$startup_sh" &
wl_pid=$!
pids+=("$wl_pid")

for ((attempt=0; attempt<80; attempt++)); do
    if [[ -s "$RUNTIME_DIRECTORY/display_name" ]]; then
        wl_name=$(cat "$RUNTIME_DIRECTORY/display_name")
        if [[ -S "$RUNTIME_DIRECTORY/$wl_name" ]]; then
            export WAYLAND_DISPLAY="$wl_name"
            break
        fi
    fi
    kill -0 "$wl_pid"
    sleep .1
done
[[ -n "${WAYLAND_DISPLAY:-}" && -S "$RUNTIME_DIRECTORY/$WAYLAND_DISPLAY" ]]

wlr-randr --output HEADLESS-1 --custom-mode "${MODE}@60Hz" >/dev/null

pcmanfm-qt --desktop --profile "$INSTANCE" &
desktop_pid=$!
pids+=("$desktop_pid")
lxqt-panel &
panel_pid=$!
pids+=("$panel_pid")

# Confirm desktop shell and panel stay alive after launch (catches immediate plugin crashes).
for ((attempt=0; attempt<5; attempt++)); do
    sleep .1
    kill -0 "$wl_pid" "$desktop_pid" "$panel_pid"
    for p in "$wl_pid" "$desktop_pid" "$panel_pid"; do
        if [[ -r "/proc/$p/stat" ]] && [[ "$(sed -n 's/.*) \([A-Z]\).*/\1/p' "/proc/$p/stat" 2>/dev/null)" == Z ]]; then
            exit 1
        fi
    done
done

NOTIFY_SOCKET="$notify_sock" systemd-notify --ready
wait -n "${pids[@]}"
exit 1
