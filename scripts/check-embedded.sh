#!/bin/sh
# The library builds for a bare-metal target, so it needs neither OpenSSL nor `std`. getrandom knows no source of
# randomness there, so the firmware provides one through getrandom's custom backend: https://docs.rs/getrandom
set -e
TARGET=thumbv7em-none-eabihf
export RUSTFLAGS='--cfg getrandom_backend="custom"'

cargo build --lib --target $TARGET
cargo build --lib --target $TARGET --no-default-features --features curve25519
