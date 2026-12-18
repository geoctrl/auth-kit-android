#!/usr/bin/env bash
# Runs the server's dev stack (compose.yaml in the server repo) on this repo's ports, with the
# pinned server image, and the integration tests against it. The dev stack turns every sign-in
# method on; the email-link pages below make links come back as <url>?token=…, the way a native
# app gets them (the sample's App Link URLs). Needs the server's compose.yaml from 30a3589 on.
#
#   scripts/dev-stack.sh up        # start postgres + auth + fake-backend
#   scripts/dev-stack.sh test      # JVM + emulator integration tests (emulator must be running)
#   scripts/dev-stack.sh down      # stop and delete the stack's data
#
# SERVER_REPO points at the server checkout (default ../server next to this repo).
set -euo pipefail

SERVER_IMAGE="${SERVER_IMAGE:-auth-kit-server:0.1.4}"   # the server version tests are pinned to
PROJECT=authkit-android
export AUTH_PORT=3140 BACKEND_PORT=3240 PG_PORT=5438 AUTH_KIT_IMAGE="$SERVER_IMAGE"
# Placeholder Google client: turns the provider on so native linking can start. Nothing calls
# Google; the tests stop at the redirect to accounts.google.com.
export GOOGLE_CLIENT_IDS="${GOOGLE_CLIENT_IDS:-authkit-test.apps.googleusercontent.com}"
export GOOGLE_CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-authkit-test-secret}"

export MAGIC_LINK_URL="${MAGIC_LINK_URL-https://localhost/auth/magic-link}"
export RESET_PASSWORD_URL="${RESET_PASSWORD_URL-https://localhost/auth/reset-password}"
export VERIFY_EMAIL_URL="${VERIFY_EMAIL_URL-https://localhost/auth/verify-email}"

here="$(cd "$(dirname "$0")/.." && pwd)"
server_repo="${SERVER_REPO:-$here/../server}"
[ -f "$server_repo/compose.yaml" ] || server_repo="$HOME/projects/auth-kit/server"

case "${1:-}" in
  up)
    (cd "$server_repo" && docker compose -p "$PROJECT" up -d --wait --no-build)
    curl -fsS "http://localhost:$AUTH_PORT/health"; echo
    ;;
  down)
    (cd "$server_repo" && docker compose -p "$PROJECT" down -v)
    ;;
  test)
    cd "$here"
    AUTHKIT_AUTH_URL="http://localhost:$AUTH_PORT" AUTHKIT_BACKEND_URL="http://localhost:$BACKEND_PORT" \
      ./gradlew :core:testDebugUnitTest --tests '*DevStack*' --rerun
    ./gradlew :core:connectedDebugAndroidTest \
      -Pandroid.testInstrumentationRunnerArguments.authkitAuthUrl="http://10.0.2.2:$AUTH_PORT" \
      -Pandroid.testInstrumentationRunnerArguments.authkitBackendUrl="http://10.0.2.2:$BACKEND_PORT" \
      -Pandroid.testInstrumentationRunnerArguments.authkitOrigin="http://localhost:$AUTH_PORT"
    ;;
  *)
    echo "usage: $0 up|test|down" >&2
    exit 2
    ;;
esac
