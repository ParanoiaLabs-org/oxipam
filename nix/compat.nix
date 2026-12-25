# oxipam in the shape of nixpkgs' linux-pam.
#
# This is a copy of linux-pam's `out` output in which
#
#   - lib/libpam.so.0 is the oxipam shim,
#   - every reference to linux-pam's own store path points at this package
#     (modules, helper programs and libpam_misc find *this* libpam),
#   - bin/oxipamd and libexec/oxipam/oxipam-modhost are added.
#
# Linux-PAM's own modules stay in lib/security. The daemon runs a module
# from there, in the module host, when it has no native port for it.
#
# Why the odd name: `system.replaceDependencies` swaps one store path for
# another inside already-built packages, which only works when both paths
# have the same length. So this derivation's name is linux-pam's with
# "linux" replaced by "oxide" (same number of letters): `oxide-pam-1.7.3`.
{
  lib,
  runCommand,
  linux-pam,
  oxipam-engine,
}:
let
  name = "oxide" + lib.removePrefix "linux" linux-pam.name;
in
assert lib.hasPrefix "linux" linux-pam.name;
assert builtins.stringLength name == builtins.stringLength linux-pam.name;
runCommand name
  {
    old = linux-pam.out;
    engine = oxipam-engine;
    passthru = {
      inherit oxipam-engine;
      # What this package stands in for.
      replaces = linux-pam;
    };
    meta = oxipam-engine.meta // {
      description = "oxipam laid out as a stand-in for linux-pam's store path";
    };
  }
  ''
    test ''${#out} -eq ''${#old}

    cp -a $old/. $out/
    chmod -R u+w $out

    # Retarget every self-reference. Same length, so this is safe in ELF
    # files too.
    find $out -type f -print0 | xargs -0 sed -i "s|$old|$out|g"
    find $out -type l | while read -r link; do
      target=$(readlink "$link")
      case "$target" in
        $old*) ln -sfn "''${target/$old/$out}" "$link" ;;
      esac
    done

    # The library itself.
    rm -f $out/lib/libpam.so $out/lib/libpam.so.0*
    install -m755 $engine/lib/libpam.so.0 $out/lib/libpam.so.0
    ln -s libpam.so.0 $out/lib/libpam.so

    # The daemon and the module host.
    mkdir -p $out/bin $out/libexec/oxipam
    # A link, not a copy: the library names the engine's own path as the
    # program to start when the daemon is down, so that one is in the
    # closure anyway.
    ln -s $engine/bin/oxipamd $out/bin/oxipamd
    install -m755 $engine/libexec/oxipam/oxipam-modhost $out/libexec/oxipam/oxipam-modhost

    # Nothing may point back at the package this one replaces: the swap
    # would then chase its own tail.
    if grep -rqF "$old" $out; then
      echo "still refers to $old:" >&2
      grep -rlF "$old" $out >&2
      exit 1
    fi
  ''
