#!/usr/bin/env bash
# Rebuilds tiny.apk, its v4 signature and signer.der with the SDK tools in the builder image.
# Each run makes a new key, so tests compare against these files, not fixed hashes.
set -euo pipefail
cd "$(dirname "$0")"
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w "${BUILDER_IMAGE:-android-builder:0.1}" sh -c '
    tools=/opt/android-sdk/build-tools/35.0.0
    $tools/aapt2 link -o unsigned.apk --manifest AndroidManifest.xml --min-sdk-version 35 \
        -I /opt/android-sdk/platforms/android-35/android.jar
    keytool -genkeypair -keystore k.jks -storepass testtest -alias t -keyalg EC \
        -groupname secp256r1 -dname CN=test -validity 36500
    $tools/apksigner sign --ks k.jks --ks-pass pass:testtest --v4-signing-enabled true \
        --out tiny.apk unsigned.apk
    keytool -exportcert -keystore k.jks -storepass testtest -alias t > signer.der
    rm unsigned.apk k.jks'
