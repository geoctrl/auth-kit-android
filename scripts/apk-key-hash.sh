#!/usr/bin/env bash
# Converts a SHA-256 certificate fingerprint (as Play Console shows it under
# App integrity → App signing, or keytool -list -v prints it) into the passkey origin.
#   scripts/apk-key-hash.sh AB:CD:EF:...
# For a keystore file instead: ./gradlew :sample:printApkKeyHash -Pkeystore=... -Pstorepass=... -Palias=...
set -euo pipefail
fp="${1:?usage: $0 <SHA-256 fingerprint, colon-separated>}"
hash="$(echo "$fp" | tr -d ': ' | xxd -r -p | base64 | tr '+/' '-_' | tr -d '=')"
echo "android:apk-key-hash:$hash"
