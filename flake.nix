{
  description = "oxipam: a drop-in replacement for Linux-PAM, in Rust";

  # One input on purpose. Everything under ./nix is a plain function of
  # pkgs, so a flake-parts user imports `flakeModules.default` or just uses
  # the outputs; nothing here needs flake-parts itself.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      perSystem = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      packagesFor = pkgs: import ./nix/packages.nix { inherit pkgs; };
    in
    {
      # security.oxipam.enable = true;
      nixosModules.default = import ./nix/module.nix self;
      nixosModules.oxipam = self.nixosModules.default;

      # pkgs.oxipam, pkgs.oxipam-engine, pkgs.oxipam-model. Does not touch
      # pkgs.pam: replacing that attribute rebuilds everything that links
      # libpam. The module swaps the library in the finished system instead.
      overlays.default = final: _prev: packagesFor final;

      # For flake-parts: `imports = [ inputs.oxipam.flakeModules.default ];`
      # adds the packages to perSystem and the module to flake.nixosModules.
      flakeModules.default = import ./nix/flake-module.nix self;

      packages = perSystem (
        pkgs:
        let
          ours = packagesFor pkgs;
        in
        ours // { default = ours.oxipam; }
      );

      checks = perSystem (
        pkgs:
        let
          ours = packagesFor pkgs;
        in
        import ./nix/checks.nix {
          inherit pkgs lib;
          inherit (ours) oxipam-engine oxipam oxipam-model;
          src = ./.;
        }
        // import ./nix/tests {
          inherit pkgs;
          module = self.nixosModules.default;
        }
      );

      devShells = perSystem (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ (packagesFor pkgs).oxipam-engine ];
          packages = [
            pkgs.lean4
            pkgs.python3
            pkgs.rust-analyzer
            pkgs.clippy
            pkgs.rustfmt
          ];
          # The Lean runtime wants the C++ library it was built with.
          LEAN_CC = "${pkgs.stdenv.cc}/bin/cc";
        };
      });

      formatter = perSystem (pkgs: pkgs.nixfmt-rfc-style);
    };
}
