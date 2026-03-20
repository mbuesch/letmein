#!/bin/sh
# -*- coding: utf-8 -*-

basedir="$(dirname "$(realpath "$0")")"

[ -f "$basedir/Cargo.toml" ] || die "basedir sanity check failed"
. "$basedir/scripts/lib.sh"

release="both"
hickory_resolver=0
while [ $# -ge 1 ]; do
    case "$1" in
        --debug|-d)
            release="debug"
            ;;
        --release|-r)
            release="release"
            ;;
        --libc-resolver)
            hickory_resolver=0
            ;;
        --hickory-resolver)
            hickory_resolver=1
            ;;
        *)
            die "Invalid option: $1"
            ;;
    esac
    shift
done

check_dynlibs()
{
    local bin
    local ldd_out

    bin="$1"

    ldd_out="$(ldd "$bin")"
    [ -z "$ldd_out" ] && die "ldd failed"

    printf '%s' "$ldd_out" | while read -r line; do
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'linux-vdso\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'libgcc_s\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'libm\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'libc\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'ld-linux-.*\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'ld-android\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'libarmmem-.*\.so' && continue
        printf '%s' "$line" | awk '{ print $1; }' | grep -qe 'libdl\.so' && continue
        die "Found unknown dynamically linked library '$line' in '$bin'"
    done
}

cd "$basedir" || die "cd basedir failed."
export LETMEIN_CONF_PREFIX="/opt/letmein"

if [ $hickory_resolver -eq 0 ]; then
    FEATURES="--no-default-features --features libc-resolver,cli,desktop"
else
    FEATURES="--no-default-features --features hickory-resolver,cli,desktop"
fi

# Debug build and test
if [ "$release" = "debug" -o "$release" = "both" ]; then
    cargo build $FEATURES || die "Cargo build (debug) failed."
    cargo test $FEATURES || die "Cargo test failed."
fi

# Release build
if [ "$release" = "release" -o "$release" = "both" ]; then
    if which cargo-auditable >/dev/null 2>&1; then
        cargo auditable build --release $FEATURES || die "Cargo build (release) failed."
        cargo audit --deny warnings bin \
            target/release/letmein \
            target/release/letmein-gui \
            target/release/letmeind \
            target/release/letmeinfwd \
            || die "Cargo audit failed."
    else
        cargo build --release $FEATURES || die "Cargo build (release) failed."
    fi
    for p in \
        target/release/letmein \
        target/release/letmeind \
        target/release/letmeinfwd
    do
        check_dynlibs "$p"
    done
fi

# vim: ts=4 sw=4 expandtab
