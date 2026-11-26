#!/bin/sh
set -e

# FEATURES: the features on top of --no-default-features, such as secp256k1,curve25519
# ALLOW_WARNINGS: when set, clippy's warnings don't fail the script. CI sets it on beta and nightly, which get new lints
# before stable
cargo check --no-default-features --features $FEATURES
if [ -n "$ALLOW_WARNINGS" ]; then
  cargo clippy --no-default-features --features $FEATURES
else
  cargo clippy --no-default-features --features $FEATURES -- -D warnings
fi
