# NixOS VM tests. They need KVM to finish in reasonable time:
#
#   nix build .#checks.x86_64-linux.vm-login -L
#
# vm-login boots two machines from the same configuration, one with
# Linux-PAM and one with oxipam, and expects the same from both. vm-daemon
# boots one and looks at what oxipamd.service may do.
{ pkgs, module }:
{
  vm-daemon = pkgs.testers.runNixOSTest (import ./daemon.nix { inherit module; });
  vm-login = pkgs.testers.runNixOSTest (import ./login.nix { inherit module; });
}
