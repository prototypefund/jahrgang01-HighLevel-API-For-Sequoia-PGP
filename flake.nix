{
  description = "sequoia-sq";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay.url = "github:oxalica/rust-overlay";
  };

  outputs = { self, nixpkgs, flake-utils, rust-overlay }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

        rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      in {
        devShells.default = pkgs.mkShell {
          nativeBuildInputs = [ 
            rustToolchain 
            pkgs.pkg-config 
            pkgs.clang 
            pkgs.libclang
          ];

          buildInputs = with pkgs; [
            rustToolchain
            rust-analyzer  
            capnproto
            nettle
            sqlite
          ];
          LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
          # RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
        };
      });
}
