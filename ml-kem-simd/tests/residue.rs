//! What is left on the stack: nothing that was made from a secret. Run it with
//! `--release`. `src/tests/residue.rs` has the same for each set of kernels.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]

use ml_kem_simd::{DecapsulationKey, EncapsulationKey};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use test_support::residue::{assert_none, left_behind};

/// Gives a key the same place each time, and leaves nothing on the stack: the C library
/// leaves addresses there, which are not the same each time.
struct OnePlace {
    place: UnsafeCell<Place>,
    is_free: AtomicBool,
}

#[repr(align(64))]
#[allow(dead_code)] // by the compiler's account
struct Place([u8; size_of::<DecapsulationKey>()]);

// SAFETY: who gets the pointer has set `is_free` to false, and nobody else has it.
unsafe impl Sync for OnePlace {}

// SAFETY: as the system's, but for one allocation at a time of exactly this layout.
unsafe impl GlobalAlloc for OnePlace {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout == Layout::new::<DecapsulationKey>() && self.is_free.swap(false, SeqCst) {
            self.place.get().cast()
        } else {
            // SAFETY: the caller's.
            unsafe { System.alloc(layout) }
        }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if at == self.place.get().cast() {
            self.is_free.store(true, SeqCst);
        } else {
            // SAFETY: it is from the system then.
            unsafe { System.dealloc(at, layout) }
        }
    }
}

#[global_allocator]
static ALLOCATOR: OnePlace = OnePlace {
    place: UnsafeCell::new(Place([0; size_of::<DecapsulationKey>()])),
    is_free: AtomicBool::new(false),
};

fn check<S: Copy>(what: &str, secrets: [S; 2], call: impl FnMut(&S)) {
    let left = left_behind(secrets, call);
    println!("{what}: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert_none(&left);
    }
}

#[test]
fn nothing_secret_is_left_on_the_stack() {
    let keys = [[1; 64], [2; 64]].map(|seed| DecapsulationKey::from_seed(&seed));
    let written = keys.each_ref().map(|key| {
        let mut dk = [0; 2400];
        key.write_bytes(&mut dk);
        dk
    });
    let ek = EncapsulationKey::new(keys[0].encapsulation_key()).unwrap();
    let expanded = ek.expand();
    let (mut c, mut k) = ([0; 1088], [0; 32]);

    ALLOCATOR.is_free.store(true, SeqCst);
    check("from_seed", [[1; 64], [2; 64]], |seed| {
        drop(DecapsulationKey::from_seed(seed));
    });
    check("from_bytes", written, |dk| {
        drop(DecapsulationKey::from_bytes(dk));
    });
    check("encapsulate", [[1; 32], [2; 32]], |m| {
        ek.encapsulate_deterministic(m, &mut c, &mut k);
    });
    check("encapsulate, expanded key", [[1; 32], [2; 32]], |m| {
        expanded.encapsulate_deterministic(m, &mut c, &mut k);
    });
    // The second key rejects it.
    let received = c;
    let mut again = [0; 2400];
    check("from_bytes, decapsulate, write_bytes", written, |dk| {
        let key = DecapsulationKey::from_bytes(dk).unwrap();
        key.decapsulate(&received, &mut k);
        key.write_bytes(&mut again);
    });

    // With another secret each time.
    check("encapsulate, random", [(), ()], |()| {
        ek.encapsulate(&mut c, &mut k).unwrap();
    });
    check("generate", [(), ()], |()| {
        drop(DecapsulationKey::generate().unwrap());
    });
}
