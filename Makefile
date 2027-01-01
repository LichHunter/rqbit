.PHONY: all build test lint fmt clean

all: build

build:
	cargo build --workspace

test:
	cargo test --workspace

lint:
	cargo clippy --workspace --all-targets
	cargo fmt --all -- --check

fmt:
	cargo fmt --all

clean:
	rm -rf target
