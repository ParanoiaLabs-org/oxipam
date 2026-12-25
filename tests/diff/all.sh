#!/usr/bin/env bash
# Every side-by-side suite at once. Each runs in a mount namespace with its
# own /etc, /dev, /run and /var/log, so the test accounts and the log socket of one do
# not get in the way of another, and the machine's own files stay untouched.
#
#   sudo tests/diff/all.sh            against the system's Linux-PAM
#   sudo REAL_LIBPAM=/nix/store/...-linux-pam-1.7.3/lib/libpam.so.0 CC=... tests/diff/all.sh
#                                     against that one, and the system's too
#                                     if there is one
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d "${TMPDIR:-/tmp}/oxipam-all-XXXXXX")

# In the namespace: private copies, then the suite.
inside='
set -e
box=$1; shift
cp -a /etc "$box/etc"; mount --bind "$box/etc" /etc
mkdir "$box/dev"; mount -t tmpfs none "$box/dev"
for n in null zero full random urandom tty; do cp -a /dev/$n "$box/dev/"; done
mkdir "$box/dev/pts" "$box/dev/shm"; mount --rbind /dev/pts "$box/dev/pts"
ln -s pts/ptmx "$box/dev/ptmx"; ln -s /proc/self/fd "$box/dev/fd"
mount --rbind "$box/dev" /dev
mount -t tmpfs -o mode=755 none /run
mount -t tmpfs -o mode=755 none /var/log
# Read-only, as on NixOS: nixpkgs builds of Linux-PAM keep old passwords
# below their own store path, and must fail to.
[ ! -d /nix/store ] || { mount --bind /nix/store /nix/store; mount -o remount,bind,ro /nix/store; }
export OXIPAM_BOX=1
exec "$@"
'

# Build before anything runs: relinking a library in use breaks its users.
build() { # reference library ("" = system)
    [ -n "$1" ] && export REAL_LIBPAM=$1 || unset REAL_LIBPAM CC
    python3 "$here/run.py" --build-only | sed -n "s/^built //p"
}

names=(); pids=()
start() { # name, reference library ("" = system), what build printed, arguments
    local name=$1 real=$2 built=$3; shift 3
    mkdir "$out/$name.box"
    ( [ -n "$real" ] && export REAL_LIBPAM=$real || unset REAL_LIBPAM CC
      # shellcheck disable=SC2086
      set -- "$@" --daemon ${built% *} --shim-dir ${built#* }
      exec unshare -m --propagation private bash -c "$inside" box "$out/$name.box" \
          python3 "$here/run.py" --system "$@" ) > "$out/$name.log" 2>&1 &
    names+=("$name"); pids+=($!)
}

given=${REAL_LIBPAM:-}; built_given=; built_system=
[ -z "$given" ] || built_given=$(build "$given")
if [ -z "${REAL_LIBPAM:-}" ] || compgen -G "/lib/*/libpam.so.0" >/dev/null || [ -e /usr/lib/libpam.so.0 ]; then
    built_system=$(build "")
fi

if [ -n "$built_given" ]; then
    # The Lean replay needs lake; say so where it is left out.
    if command -v lake >/dev/null; then
        start native "$given" "$built_given" --model
    else
        echo "lake is not on PATH: stack walks are not replayed through the Lean model"
        start native "$given" "$built_given"
    fi
    # Helpers from a service, as on NixOS; the system suite below has the
    # daemon start them itself.
    start hosted "$given" "$built_given" --hosted --served
    start private "$given" "$built_given" --private
fi
if [ -n "$built_system" ]; then
    start system-native "" "$built_system"
    start system-hosted "" "$built_system" --hosted
fi

bad=0
for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then verdict=ok; else verdict=FAILED; bad=1; fi
    printf '%-7s %-14s %s\n' "$verdict" "${names[$i]}" "$(grep -E "scenarios identical|logged walks" "$out/${names[$i]}.log" | paste -sd"|" | cut -c1-200)"
done
if [ $bad = 0 ]; then rm -rf --one-file-system "$out"; else echo "logs: $out"; fi
exit $bad
