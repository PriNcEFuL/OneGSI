#!/system/bin/sh
# OneOS on-device GSI patching engine wrapper.
# Runs strictly inside a private mount namespace (unshare -m), attaches
# system.raw read-only on a loop device, mounts ext4 or EROFS read-only,
# invokes GsiPatchEngineCli via app_process64, and tears down the mount and
# loop device automatically on exit.
#
# Usage:
#   oneos_engine.sh <stage> <busybox> <apkPath> <hostSdk> <hostOneUi> <familyOverride>
#   oneos_engine.sh --clean-out <stage>
set -u

if [ "${1:-}" = "--clean-out" ]; then
    ST="${2:-}"
    case "$ST" in /data/local/tmp/oneos|/data/local/tmp/lineage_stage) ;; *) exit 3 ;; esac
    rm -rf "$ST/incoming/engine_out" "$ST/incoming/engine_work" "$ST/incoming/mnt" 2>/dev/null || true
    exit 0
fi

if [ "${1:-}" != "--isolated" ]; then
    BB_EXEC="${2:-}"
    [ -x "$BB_EXEC" ] || { echo "@@FAILED busybox missing for oneos_engine.sh"; exit 4; }
    exec "$BB_EXEC" unshare -m /system/bin/sh "$0" --isolated "$@"
fi
shift

STAGE="${1:-}"
BB="${2:-}"
APK_PATH="${3:-}"
HOST_SDK="${4:-37}"
HOST_ONEUI="${5:-0}"
FAMILY_OVERRIDE="${6:-auto}"

[ -d "$STAGE" ] && [ -f "$STAGE/system.raw" ] || { echo "@@REFUSED system.raw missing for engine"; exit 2; }
[ -x "$BB" ] || { echo "@@FAILED busybox missing"; exit 4; }
[ -f "$APK_PATH" ] || { echo "@@REFUSED OneOS APK missing at $APK_PATH"; exit 2; }

MNT="$STAGE/incoming/mnt"
OUT="$STAGE/incoming/engine_out"
WORK="$STAGE/incoming/engine_work"
LOOP=""

cleanup() {
    rc=$?
    if [ -n "$MNT" ]; then
        "$BB" umount "$MNT" 2>/dev/null || "$BB" umount -l "$MNT" 2>/dev/null || true
    fi
    if [ -n "$LOOP" ]; then
        "$BB" losetup -d "$LOOP" 2>/dev/null || true
    fi
    rm -rf "$WORK" "$MNT" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT INT TERM HUP

rm -rf "$MNT" "$OUT" "$WORK" 2>/dev/null || true
mkdir -p "$MNT" "$OUT" "$WORK" || { echo "@@FAILED could not create engine directories"; exit 4; }

# Ensure a few loop nodes exist on fresh devices.
i=90
while [ "$i" -le 105 ]; do
    minor=$((i * 8))
    [ -b "/dev/block/loop$i" ] || mknod "/dev/block/loop$i" b 7 "$minor" 2>/dev/null || true
    i=$((i + 1))
done

LOOP=$("$BB" losetup -f 2>/dev/null)
[ -n "$LOOP" ] || { echo "@@FAILED no free loop device"; exit 4; }

"$BB" losetup -r "$LOOP" "$STAGE/system.raw" || { echo "@@REFUSED could not attach system.raw read-only"; LOOP=""; exit 2; }

MAGIC=$("$BB" od -An -j 1024 -N 4 -tx1 "$STAGE/system.raw" 2>/dev/null | tr -d ' \n')
if [ "$MAGIC" = e2e1f5e0 ]; then
    echo "@@STEP [3%] Mounting EROFS GSI image read-only"
    "$BB" mount -t erofs -o ro "$LOOP" "$MNT" || { echo "@@REFUSED failed to mount EROFS GSI image"; exit 2; }
else
    echo "@@STEP [3%] Mounting ext4 GSI image read-only"
    "$BB" mount -t ext4 -o ro,noload "$LOOP" "$MNT" || "$BB" mount -t ext4 -o ro "$LOOP" "$MNT" || { echo "@@REFUSED failed to mount ext4 GSI image"; exit 2; }
fi

[ -f "$MNT/system/build.prop" ] || { echo "@@REFUSED mounted image has no /system/build.prop"; exit 2; }

APP_PROC=/system/bin/app_process64
[ -x "$APP_PROC" ] || APP_PROC=/system/bin/app_process
[ -x "$APP_PROC" ] || { echo "@@FAILED app_process64 not found"; exit 4; }

CLASSPATH="$APK_PATH" "$APP_PROC" -Xms64m -Xmx768m /system/bin com.fahadali.oneos.engine.GsiPatchEngineCli \
    "$MNT" "$OUT" "$WORK" "$HOST_SDK" "$HOST_ONEUI" "$FAMILY_OVERRIDE"
