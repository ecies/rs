#!/bin/sh
# A binary outside the dev-dependencies links ecies and runs, with and without `std`
set -e
cd "$(dirname "$0")/../tests/link-check"

# $1: the cargo arguments, word-split on purpose
run() {
  echo "== ${1:-default features}"
  cargo run --quiet $1
}

run ""
run "--features std"
run "--no-default-features --features curve25519"
run "--features curve25519,std"
