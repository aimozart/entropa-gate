{
  description = "Entropa Gate: build and check environment (stage 0)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      # One source of truth for the Rust version: rust-toolchain.toml.
      rust = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = [ rust pkgs.pkg-config pkgs.cmake pkgs.nodejs pkgs.minisign pkgs.cargo-deny pkgs.cargo-audit pkgs.gitleaks ];
      };
    };
}
