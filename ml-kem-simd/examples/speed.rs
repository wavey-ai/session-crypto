//! What the operations cost here, without the random bytes of the operating system.
//!
//!     cargo run --release --example speed [operation] [rounds]
//!
//! For exact instruction counts, two runs under `perf stat -e instructions:u` with
//! different numbers of rounds, and the difference: see `tools/instructions.sh`.

use ml_kem_simd::{DecapsulationKey, EncapsulationKey};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut args = std::env::args().skip(1);
    let only = args.next().unwrap_or_default();
    let rounds: u32 = args.next().map_or(20_000, |n| n.parse().expect("a number"));
    let run = |name: &str, f: &mut dyn FnMut()| {
        if !name.starts_with(&only) {
            return;
        }
        let mut best = f64::MAX;
        for _ in 0..10 {
            let start = Instant::now();
            for _ in 0..rounds / 10 {
                f();
            }
            best = best.min(start.elapsed().as_nanos() as f64 / f64::from(rounds / 10));
        }
        println!("{name:44} {best:9.0} ns");
    };

    let (seed, m) = ([7; 64], [9; 32]);
    let key = DecapsulationKey::from_seed(&seed);
    let ek = *key.encapsulation_key();
    let (mut c, mut k, mut dk) = ([0; 1088], [0; 32], [0; 2400]);
    key.write_bytes(&mut dk);
    let checked = EncapsulationKey::new(&ek).expect("valid");
    let expanded = checked.expand();
    expanded.encapsulate_deterministic(&m, &mut c, &mut k);
    let received = c;

    run("generate", &mut || {
        black_box(DecapsulationKey::from_seed(black_box(&seed)));
    });
    run("write", &mut || key.write_bytes(black_box(&mut dk)));
    run("check", &mut || {
        black_box(EncapsulationKey::new(black_box(&ek)).expect("valid"));
    });
    run("encapsulate", &mut || {
        checked.encapsulate_deterministic(black_box(&m), &mut c, &mut k);
        black_box((&c, &k));
    });
    run("again encapsulate, expanded key", &mut || {
        expanded.encapsulate_deterministic(black_box(&m), &mut c, &mut k);
        black_box((&c, &k));
    });
    run("decapsulate", &mut || {
        key.decapsulate(black_box(&received), &mut k);
        black_box(&k);
    });
    run("read", &mut || {
        black_box(DecapsulationKey::from_bytes(black_box(&dk)).expect("valid"));
    });
}
