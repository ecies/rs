use core::time::Duration;
use criterion::{Criterion, criterion_group, criterion_main};
use ecies::{Config, SymmetricAlgorithm, decrypt_with_config, encrypt_with_config};

const BIG_MSG_SIZE: usize = 100 * 1024 * 1024;
const BIGGER_MSG_SIZE: usize = 200 * 1024 * 1024;

/// One group per cipher, so `cargo bench -- aes-256-gcm` runs one. AES-256-GCM runs on OpenSSL with `aes-openssl`
const CIPHERS: [(&str, Config); 2] = [
    ("aes-256-gcm", Config::DEFAULT),
    (
        "xchacha20",
        Config {
            symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
            ..Config::DEFAULT
        },
    ),
];

fn criterion_benchmark(c: &mut Criterion) {
    let (sk, pk) = ecies::secp256k1::generate_keypair();
    let (sk, pk) = (&sk.serialize(), &pk.serialize());

    let messages = [
        ("32B", vec![7u8; 32]),
        ("100M", vec![1u8; BIG_MSG_SIZE]),
        ("200M", vec![2u8; BIGGER_MSG_SIZE]),
    ];

    for (cipher, config) in &CIPHERS {
        let mut group = c.benchmark_group(*cipher);
        for (size, msg) in &messages {
            let encrypted = encrypt_with_config(pk, msg, &[], config).unwrap();
            group.bench_function(format!("encrypt {size}"), |b| {
                b.iter(|| encrypt_with_config(pk, msg, &[], config).unwrap())
            });
            group.bench_function(format!("decrypt {size}"), |b| {
                b.iter(|| decrypt_with_config(sk, &encrypted, &[], config).unwrap())
            });
        }
        group.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10).measurement_time(Duration::new(30, 0));
    targets = criterion_benchmark
}
criterion_main!(benches);
