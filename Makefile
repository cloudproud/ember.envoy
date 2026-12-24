.DEFAULT_GOAL := build

.PHONY: build lint test check-version

build:
	cargo build --locked --release

lint:
	cargo clippy --locked --all-targets -- -D warnings

test:
	cargo test --locked -- --include-ignored

# The version a release tag names.
check-version:
	@cargo metadata --locked --no-deps --format-version 1 | \
	  jq -e --arg version "$(VERSION)" 'all(.packages[]; "v" + .version == $$version)' >/dev/null || \
	  { echo "$(VERSION) is not the version of the crate" >&2; exit 1; }
