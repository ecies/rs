#!/bin/sh
# 0.3 reads and writes the payloads of ecies 0.2.16, once per 0.2 setup, written as a 0.2 user would turn it on
set -e
cd "$(dirname "$0")/../tests/cross-version"

# $1: the cargo arguments, word-split on purpose
run() {
  echo "== 0.2 setup: ${1:-default features}"
  cargo test --quiet $1
}

run ""
run "--no-default-features --features aes-rust"
run "--features aes-short-nonce"
run "--no-default-features --features aes-rust,aes-12bytes-nonce"
# 0.2.16 can't build xchacha20 beside its default OpenSSL AES (E0252), and its README turns the default off
run "--no-default-features --features xchacha20"
run "--features x25519"
run "--features ed25519"
run "--no-default-features --features x25519,xchacha20"
run "--no-default-features --features aes-rust,ed25519,aes-short-nonce"
# 0.3's OpenSSL AES against 0.2's default
run "--features v03-aes-openssl"
