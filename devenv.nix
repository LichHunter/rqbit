# Development environment for rqbit: `devenv shell`, or automatically through
# direnv (`.envrc`).
{ pkgs, ... }:
{
  # rustc, cargo, clippy, rustfmt and rust-analyzer from nixpkgs.
  languages.rust.enable = true;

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
    # PMD's CPD finds duplicated code (pre-push hook below).
    pmd
  ];

  # Commit gate (installed into .git/hooks on entering the shell).
  # The workspace lints and thresholds live in Cargo.toml and clippy.toml.
  # Production code (library, binaries, examples) gets the full clarity lints;
  # test targets are exempt from function length and nesting, because scenario
  # tests are long by nature. Existing production offenders carry
  # `#[expect(clippy::...)]`, which turns into a warning once they are fixed.
  git-hooks.hooks = {
    rustfmt.enable = true;

    clippy-production = {
      enable = true;
      name = "clippy (library, binaries, examples)";
      entry = "cargo clippy --lib --bins --examples --features librqbit/protocol-linux-tests,librqbit/protocol-interop-tests -- -D warnings";
      files = "\\.(rs|toml)$";
      pass_filenames = false;
    };

    clippy-tests = {
      enable = true;
      name = "clippy (tests)";
      entry = "cargo clippy --tests --features librqbit/protocol-linux-tests,librqbit/protocol-interop-tests -- -D warnings -A clippy::too_many_lines -A clippy::excessive_nesting";
      files = "\\.(rs|toml)$";
      pass_filenames = false;
    };

    # Whole-tree check: a staged-only scan would miss copies across files.
    # 150 tokens finds no duplicates in production code today; test fixtures are skipped.
    cpd = {
      enable = true;
      name = "duplicate code (PMD CPD)";
      entry = "pmd cpd --language rust --minimum-tokens 150 --dir crates --exclude crates/librqbit/tests --exclude crates/protocol_test_support --exclude crates/librqbit/src/tests --exclude crates/tracker_comms/src/scheduler_tests.rs --exclude crates/librqbit_core/src/torrent_metainfo_v2/tests.rs --exclude crates/dht/src/phase4_tests.rs --exclude crates/librqbit/src/session/listener_tests.rs --exclude crates/librqbit/src/torrent_state/live/peer/phase2_tests.rs --no-fail-on-error";
      files = "\\.rs$";
      pass_filenames = false;
      stages = [ "pre-push" ];
    };
  };

  # A Postgres for the session persistence tests (`postgres` feature of librqbit). Every test
  # creates and drops its own database, so the role is a superuser. Loopback only, no password.
  # `devenv up` starts it; `devenv test` starts it, runs `enterTest` below and stops it.
  services.postgres = {
    enable = true;
    listen_addresses = "127.0.0.1";
    port = 54329;
    initialScript = "CREATE ROLE rqbit SUPERUSER LOGIN;";
  };
  env.RQBIT_TEST_POSTGRES_URL = "postgres://rqbit@127.0.0.1:54329/postgres?sslmode=disable";

  # `devenv test`: the tests that need a database. The rest of the suite needs no service.
  enterTest = ''
    cargo test -p librqbit --lib --features postgres session_persistence
  '';

  # cargo-llvm-cov needs the llvm-cov/llvm-profdata of the LLVM rustc was built
  # with; the nixpkgs toolchain has no rustup `llvm-tools` component.
  env.LLVM_COV = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-cov";
  env.LLVM_PROFDATA = "${pkgs.rustc.llvmPackages.llvm}/bin/llvm-profdata";
}
