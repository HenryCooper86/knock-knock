#!/bin/sh
# Builds the Go code of this repository into ios/Core/Mobile.xcframework, the
# library the iPhone app and its tunnel extension are made around. It needs
# Go and Xcode. Run it once before opening ios/Knock.xcodeproj, and again
# when the Go code changes.
set -eu
cd "$(dirname "$0")/.."

# gomobile and gobind are built from the version this module names, into a
# folder of their own, so nothing is installed on the computer.
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
go build -o "$tools/gomobile" golang.org/x/mobile/cmd/gomobile
go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
PATH="$tools:$PATH"

rm -rf ios/Core/Mobile.xcframework
mkdir -p ios/Core
gomobile bind -target=ios,iossimulator -iosversion=16.0 -ldflags="-s -w" \
    -o ios/Core/Mobile.xcframework ./mobile
echo "Built ios/Core/Mobile.xcframework"
