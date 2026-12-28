#!/bin/sh
# Builds the Go code of this repository into app/libs/knock-core.aar, the
# library the Android app is made around. It needs Go, the Android SDK with an
# NDK (ANDROID_HOME, or Android Studio's default place on a Mac), and a JDK.
set -eu
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:=$HOME/Library/Android/sdk}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ANDROID_NDK_HOME=$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -1)
fi
studio="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
if [ -z "${JAVA_HOME:-}" ] && [ -d "$studio" ]; then
    JAVA_HOME=$studio
fi
export ANDROID_HOME ANDROID_NDK_HOME JAVA_HOME

# gomobile and gobind are built from the version this module names, into a
# folder of their own, so nothing is installed on the computer.
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
go build -o "$tools/gomobile" golang.org/x/mobile/cmd/gomobile
go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
PATH="$tools:$PATH"

mkdir -p android/app/libs
gomobile bind -target=android/arm64,android/amd64 -androidapi 26 \
    -javapkg net.bionicloud.knock.core -ldflags="-s -w" \
    -o android/app/libs/knock-core.aar ./mobile
echo "Built android/app/libs/knock-core.aar"
