# oxipamd, libpam.so.0 (the shim) and oxipam-modhost.
{
  lib,
  rustPlatform,
  stdenv,
}:
rustPlatform.buildRustPackage {
  pname = "oxipam-engine";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../scripts
      ../include
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  # The engine a root program starts for itself when the daemon cannot be
  # reached (crates/oxipam-shim/src/private.rs). Compiled into the library:
  # a setuid program must not learn this path from its invoker.
  env.OXIPAM_DAEMON = "${placeholder "out"}/bin/oxipamd";

  # rustc cannot give a cdylib Linux-PAM's symbol versions, so the shim is
  # built as a static archive and linked here with the version script.
  postBuild = ''
    archive=$(find target -name liboxipam_shim.a -path '*release*' | head -n1)
    test -n "$archive"
    OXIPAM_SHIM_ARCHIVE=$archive CC=$CC sh scripts/link-shim.sh "$PWD/shim-out"

    # The Rust halves of the comparisons with the Lean model (nix/checks.nix).
    cargo build --release --frozen --target ${stdenv.hostPlatform.rust.rustcTarget} \
      -p oxipam-core --example evalcase --example policycase -p oxipam-proto --example wirecase
  '';

  postInstall = ''
    mkdir -p $out/lib $out/libexec/oxipam/tests $out/include
    install -m755 shim-out/libpam.so.0 $out/lib/libpam.so.0
    ln -s libpam.so.0 $out/lib/libpam.so
    # The module host must find the library next to it, wherever the pair
    # is copied (compat.nix moves both): its rpath is $ORIGIN/../../lib.
    $CC -O2 -o $out/libexec/oxipam/oxipam-modhost crates/oxipam-shim/c/modhost.c \
      -L$out/lib -l:libpam.so.0 -Wl,-rpath,'$ORIGIN/../../lib' -Wl,-z,relro -Wl,-z,now
    cp -r include/security $out/include/
    for t in evalcase policycase wirecase; do
      install -m755 "$(find target -path '*release/examples*' -name $t -type f | head -n1)" \
        $out/libexec/oxipam/tests/$t
    done
  '';

  doCheck = true;

  meta = {
    description = "Drop-in replacement for Linux-PAM: a thin libpam.so.0 and a Rust daemon";
    license = lib.licenses.lgpl21Plus;
    platforms = lib.platforms.linux;
    mainProgram = "oxipamd";
  };
}
