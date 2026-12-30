# Development environment for rqbit: `devenv shell`, or automatically through
# direnv (`.envrc`).
{ pkgs, ... }:
{
  # rustc, cargo, clippy, rustfmt and rust-analyzer from nixpkgs.
  languages.rust.enable = true;

  # Web UI and desktop front ends (`make webui-dev`, `npm run format`).
  languages.javascript = {
    enable = true;
    npm.enable = true;
  };

  # scripts/protocol_acceptance.py and scripts/protocol_oracle.py.
  languages.python.enable = true;

  packages = with pkgs; [
    git
    gnumake
    # The default `default-tls` feature links OpenSSL.
    openssl
    pkg-config
    # Linux namespace tests (`protocol-linux-tests`): `ip` and `unshare`.
    iproute2
    util-linux
    # Source-based coverage.
    cargo-llvm-cov
  ];

  # cargo-llvm-cov needs the llvm-cov/llvm-profdata of the LLVM rustc was built
  # with; the nixpkgs toolchain has no rustup `llvm-tools` component.
  env.LLVM_COV = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-cov";
  env.LLVM_PROFDATA = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-profdata";
}
