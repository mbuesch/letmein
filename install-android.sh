#!/bin/sh
set -e

basedir="$(dirname "$(realpath "$0")")"
cd "$basedir"

#adb uninstall ch.bues.letmein 2>/dev/null || true
adb install ./letmein-aarch64.apk
