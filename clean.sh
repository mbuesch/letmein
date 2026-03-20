#!/bin/sh
set -e

basedir="$(dirname "$(realpath "$0")")"
cd "$basedir"

rm -f letmein-aarch64-unsigned.apk
rm -f letmein-aarch64.apk
rm -f letmein-aarch64.apk.idsig
rm -f letmein-aarch64-release.apk
rm -f letmein-aarch64-release.apk.idsig
rm -f letmein-aarch64-unsigned.aab
rm -f letmein-aarch64.aab
rm -f letmein-aarch64-release.aab
cargo clean
