# Check every Lean proof and build the executable model.
{
  lib,
  stdenv,
  lean4,
}:
stdenv.mkDerivation {
  pname = "oxipam-model";
  version = "0.1.0";
  src = ../lean;
  nativeBuildInputs = [ lean4 ];
  buildPhase = ''
    runHook preBuild
    export HOME=$TMPDIR
    LEAN_CC=$CC lake build
    # No proof may be skipped.
    if grep -rn 'sorry' --include='*.lean' Oxipam Oxipam.lean; then
      echo "sorry found" >&2; exit 1
    fi
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    install -Dm755 .lake/build/bin/oxipam-model $out/bin/oxipam-model
    runHook postInstall
  '';
  meta = {
    description = "Lean 4 model of the oxipam stack evaluator and wire format, with proofs";
    license = lib.licenses.lgpl21Plus;
    platforms = lib.platforms.linux;
    mainProgram = "oxipam-model";
  };
}
