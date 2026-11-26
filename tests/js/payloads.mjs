// Payloads between ecies and eciesjs, one per line: the config in eciesjs's names, the receiver's secret key in hex,
// then the payload in hex. Every config encrypts "hello world" to a fresh key.
//
//   node payloads.mjs encrypt          prints the payloads of eciesjs, as in ../js_payloads.txt
//   node payloads.mjs decrypt <file>   decrypts the payloads of `cargo run --example rust_payloads --features curve25519`
import { readFileSync } from "node:fs";
import { decrypt, encrypt, PrivateKey } from "eciesjs";
import { Config } from "eciesjs/config";

const MESSAGE = "hello world";

// the same configs, with the same names, as configs.rs
function* configs() {
  const curves = [
    [
      "secp256k1",
      [
        [false, false],
        [true, false],
        [false, true],
        [true, true],
      ],
    ],
    ["x25519", [[false, false]]],
    ["ed25519", [[false, false]]],
  ];
  for (const [ellipticCurve, flags] of curves) {
    for (const [isEphemeralKeyCompressed, isHkdfKeyCompressed] of flags) {
      for (const [symmetricAlgorithm, symmetricNonceLength] of [
        ["aes-256-gcm", 16],
        ["aes-256-gcm", 12],
        ["xchacha20", 16],
      ]) {
        const fields = {
          ellipticCurve,
          isEphemeralKeyCompressed,
          isHkdfKeyCompressed,
          symmetricAlgorithm,
          symmetricNonceLength,
        };
        yield { names: Object.values(fields).join(" "), config: Object.assign(new Config(), fields) };
      }
    }
  }
}

const [mode, file] = process.argv.slice(2);
if (mode === "encrypt") {
  for (const { names, config } of configs()) {
    const sk = new PrivateKey(undefined, config.ellipticCurve);
    const payload = encrypt(sk.publicKey.toBytes(), new TextEncoder().encode(MESSAGE), config);
    console.log(`${names} ${sk.toHex()} ${Buffer.from(payload).toString("hex")}`);
  }
} else if (mode === "decrypt") {
  const lines = readFileSync(file, "utf8").split("\n");
  for (const { names, config } of configs()) {
    const line = lines.find((line) => line.startsWith(`${names} `));
    if (line === undefined) throw new Error(`no payload for ${names}`);

    const [sk, payload] = line.slice(names.length + 1).split(" ");
    let decrypted;
    try {
      decrypted = decrypt(sk, Buffer.from(payload, "hex"), config);
    } catch (cause) {
      throw new Error(`${names}: decryption failed`, { cause });
    }
    const text = new TextDecoder().decode(decrypted);
    if (text !== MESSAGE) throw new Error(`${names}: decrypted ${JSON.stringify(text)}`);
    console.log(`${names} ok`);
  }
} else {
  throw new Error("usage: node payloads.mjs encrypt | node payloads.mjs decrypt <file>");
}
