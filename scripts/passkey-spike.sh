#!/usr/bin/env bash
# The Android passkey spike on a real phone, in one command. See README "Passkey spike".
#
#   scripts/passkey-spike.sh up            # stack (rpID fullplate.app) + adb reverse + install + launch
#   scripts/passkey-spike.sh code <email>  # print the latest sign-in code sent to <email>
#   scripts/passkey-spike.sh down          # stop the stack, remove adb reverse
#
# Needs: Docker running, the server image (SERVER_IMAGE), one phone on USB with USB debugging,
# and fullplate.app/.well-known/assetlinks.json listing APP_ID with the debug key's fingerprint.
set -euo pipefail

APP_ID="${APP_ID:-app.fullplate.passkeyspike}"
SERVER_IMAGE="${SERVER_IMAGE:-auth-kit-server:0.1.4}"
PROJECT=authkit-android-spike
export AUTH_PORT=3140 BACKEND_PORT=3240 PG_PORT=5438 AUTH_KIT_IMAGE="$SERVER_IMAGE"

here="$(cd "$(dirname "$0")/.." && pwd)"
server_repo="${SERVER_REPO:-$here/../server}"
[ -f "$server_repo/compose.yaml" ] || server_repo="$HOME/projects/auth-kit/server"
adb="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
export JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home -v 17)}"

compose() {
  docker compose -f "$server_repo/compose.yaml" -f "$here/sample/compose.spike.yaml" -p "$PROJECT" "$@"
}

case "${1:-}" in
  up)
    cd "$here"
    hash_out="$(./gradlew -q :sample:printApkKeyHash)"
    echo "$hash_out"
    export ANDROID_APK_KEY_HASH="$(echo "$hash_out" | sed -n 's/^PASSKEY_ORIGINS add: //p')"
    compose up -d --wait --no-build
    "$adb" reverse tcp:"$AUTH_PORT" tcp:"$AUTH_PORT"
    ./gradlew -q :sample:installDebug -Pauthkit.sample.applicationId="$APP_ID" \
      -Pauthkit.sample.authUrl="http://localhost:$AUTH_PORT"
    "$adb" shell am start -n "$APP_ID/dev.authkit.sample.MainActivity" >/dev/null
    cat <<MSG

Ready. On the phone (app "auth-kit sample", server http://localhost:$AUTH_PORT):
  1. Email me a code, to any address. Then: scripts/passkey-spike.sh code <that address>
  2. Enter the code: signed in.
  3. Add a passkey (screen lock prompt).
  4. Sign out, then "Sign in with a passkey".
  5. Get JWT claims: sub matches, email_verified true.
assetlinks.json must list "$APP_ID" with the fingerprint above.
MSG
    ;;
  code)
    curl -fsS "http://localhost:$BACKEND_PORT/test/emails?to=${2:?email}" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["emails"][0]["data"]["code"])'
    ;;
  down)
    "$adb" reverse --remove tcp:"$AUTH_PORT" || true
    ANDROID_APK_KEY_HASH=unused compose down -v
    ;;
  *)
    echo "usage: $0 up|code <email>|down" >&2
    exit 2
    ;;
esac
