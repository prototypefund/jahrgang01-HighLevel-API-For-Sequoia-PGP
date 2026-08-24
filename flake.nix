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
        cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        msrv = cargoToml.package.rust-version;
        rustToolchain = pkgs.rust-bin.fromRustupToolchain { channel = msrv; };
        # Change here for a different rust version
        # rustToolchain = pkgs.rust-bin.stable."1.85.0".default; 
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
        };
      });
}
