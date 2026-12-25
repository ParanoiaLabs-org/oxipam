# Checks that run inside the build sandbox, as an unprivileged user.
# `nix flake check` runs all of them; the NixOS VM tests are in ./tests.
{
  pkgs,
  lib,
  src,
  oxipam-engine,
  oxipam,
  oxipam-model,
}:
let
  tests = "${oxipam-engine}/libexec/oxipam/tests";
  realPam = "${pkgs.linux-pam}/lib/libpam.so.0";

  run =
    name: script:
    pkgs.runCommand "oxipam-check-${name}"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.stdenv.cc
        ];
        inherit src;
        OXIPAM_MODEL = lib.getExe oxipam-model;
        OXIPAM_EVALCASE = "${tests}/evalcase";
        OXIPAM_WIRECASE = "${tests}/wirecase";
        OXIPAM_POLICYCASE = "${tests}/policycase";
        REAL_LIBPAM = realPam;
      }
      ''
        export HOME=$TMPDIR
        cd $src
        ${script}
        touch $out
      '';

  diff =
    extra:
    "python3 tests/diff/run.py --flavor upstream --daemon ${oxipam-engine}/bin/oxipamd"
    + " --shim-dir ${oxipam-engine}/lib --modhost ${oxipam-engine}/libexec/oxipam/oxipam-modhost ${extra}";
in
{
  # Unit and end-to-end tests run in the package's own check phase.
  engine = oxipam-engine;

  # Every Lean proof is checked when this builds.
  proofs = oxipam-model;

  # The compat layout builds and holds no reference to the real linux-pam.
  compat = oxipam;

  # Lean stack model against the Rust evaluator.
  model-stack = run "model-stack" "python3 tests/model/run.py --random 100000";

  # Lean codecs against the Rust reader and writer.
  model-wire = run "model-wire" "python3 tests/model/wire.py --random 1500";

  # Who says what when, between application and daemon and between daemon and
  # module helper: the tables the Rust code uses against the ones the Lean
  # proofs are about, all 223 entries.
  model-talk = run "model-talk" "python3 tests/model/talk.py";

  # Lean model of who may call what against the engine's table: all 360
  # inputs.
  model-policy = run "model-policy" "python3 tests/model/policy.py";

  # The same C program against nixpkgs' linux-pam and against oxipam, with
  # native modules; then every stack walk replayed in the Lean model.
  diff-native = run "diff-native" (diff "--random 600 --model");

  # Killing and restarting the daemon under a running application.
  daemon-restart = run "daemon-restart" (
    "python3 tests/diff/daemon_restart.py --daemon ${oxipam-engine}/bin/oxipamd --shim-dir ${oxipam-engine}/lib"
  );

  # The same with every module run from linux-pam's own .so files in the
  # module host.
  diff-hosted = run "diff-hosted" (diff "--random 600 --hosted");
}
