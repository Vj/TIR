#!/system/bin/sh
# Read-only runtime inspection for UID, running services, granted permissions, and sandbox boundary.
PKG="$1"
case "$PKG" in
  ""|*[!A-Za-z0-9._]*)
    echo "ERROR=invalid package identifier"
    exit 2
    ;;
esac

PID="$(pidof "$PKG" 2>/dev/null | awk '{print $1}')"
if [ -n "$PID" ]; then
  echo "RUNNING=true"
  echo "PID=$PID"
  UID_VAL="$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$PID/status" 2>/dev/null | head -n 1)"
  echo "UID=${UID_VAL:-unknown}"
else
  echo "RUNNING=false"
  echo "PID="
  echo "UID="
fi

DUMP="$(dumpsys package "$PKG" 2>/dev/null)"
if [ -z "$DUMP" ] || ! printf '%s\n' "$DUMP" | grep -q "Package \[$PKG\]"; then
  echo "PACKAGE_INSTALLED=false"
else
  echo "PACKAGE_INSTALLED=true"
  GRANTED="$(printf '%s\n' "$DUMP" | grep -E "granted=true" | head -n 25 | tr '\n' ';')"
  echo "GRANTED_PERMS=$GRANTED"
fi

SERVICES="$(dumpsys activity services "$PKG" 2>/dev/null | grep -E "ServiceRecord\{" | head -n 10 | tr '\n' ';')"
echo "RUNNING_SERVICES=$SERVICES"

if run-as "$PKG" ls "/data/data/$PKG" >/dev/null 2>&1; then
  echo "SANDBOX_ACCESS=run-as"
  TMP_COUNT="$(run-as "$PKG" find "/data/data/$PKG/cache" "/data/data/$PKG/code_cache" "/data/data/$PKG/app_webview" -type f 2>/dev/null | wc -l | tr -d ' ')"
  echo "CACHE_WEBVIEW_FILES=${TMP_COUNT:-0}"
else
  echo "SANDBOX_ACCESS=restricted"
  echo "CACHE_WEBVIEW_FILES=unavailable"
fi
