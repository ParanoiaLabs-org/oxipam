# A flake-parts module: oxipam's packages in perSystem, its NixOS module in
# flake.nixosModules.
self:
{ ... }:
{
  flake.nixosModules.oxipam = self.nixosModules.default;
  perSystem =
    { pkgs, ... }:
    {
      packages = import ./packages.nix { inherit pkgs; };
    };
}
