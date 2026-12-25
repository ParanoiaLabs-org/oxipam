#!/bin/sh
# Link libpam.so.0 from the Rust static archive and the one C file, with
# Linux-PAM's symbol versions, and the module host program next to it.
#
# usage: scripts/link-shim.sh [OUTDIR] [PROFILE]
#        OXIPAM_SHIM_ARCHIVE=path/to/liboxipam_shim.a scripts/link-shim.sh OUTDIR
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$here/target/shim}
profile=${2:-release}
cc=${CC:-cc}

# OXIPAM_SHIM_ARCHIVE: a liboxipam_shim.a that is already built (the Nix
# package builds the workspace first and only links here).
if [ -n "${OXIPAM_SHIM_ARCHIVE:-}" ]; then
    archive=$OXIPAM_SHIM_ARCHIVE
else
    if [ "$profile" = release ]; then
        cargo build --manifest-path "$here/Cargo.toml" --release -p oxipam-shim
    else
        cargo build --manifest-path "$here/Cargo.toml" -p oxipam-shim
    fi
    archive=${CARGO_TARGET_DIR:-$here/target}/$profile/liboxipam_shim.a
fi

mkdir -p "$out"
"$cc" -shared -fPIC -O2 -Wall -Wextra \
    -o "$out/libpam.so.0" \
    "$here/crates/oxipam-shim/c/variadic.c" \
    -Wl,--whole-archive "$archive" -Wl,--no-whole-archive \
    -Wl,--version-script="$here/crates/oxipam-shim/libpam.map" \
    -Wl,-soname,libpam.so.0 \
    -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack \
    -Wl,--no-undefined \
    -lpthread -ldl -lm -lc -lgcc_s
ln -sf libpam.so.0 "$out/libpam.so"

# The module host: a process for C modules, linked against the library above.
"$cc" -O2 -Wall -Wextra -o "$out/oxipam-modhost" \
    "$here/crates/oxipam-shim/c/modhost.c" \
    -L"$out" -l:libpam.so.0 -Wl,-rpath,"\$ORIGIN" \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
echo "$out/libpam.so.0"
