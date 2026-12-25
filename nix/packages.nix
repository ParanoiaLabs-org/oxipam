# The packages, as a plain function of pkgs so that both the flake and the
# overlay use the same definitions.
{ pkgs }:
rec {
  # Daemon, libpam.so.0 shim and module host, in their own layout.
  oxipam-engine = pkgs.callPackage ./engine.nix { };

  # The same, laid out like nixpkgs' linux-pam so that it can stand in for
  # it: see compat.nix.
  oxipam = pkgs.callPackage ./compat.nix { inherit oxipam-engine; };

  # The Lean proofs and the executable model built from them.
  oxipam-model = pkgs.callPackage ./model.nix { };
}
