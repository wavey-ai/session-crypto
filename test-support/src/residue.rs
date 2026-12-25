//! What a call leaves on the stack that was made from a secret, where nothing
//! would wipe it.
//!
//! The call is made twice, with two secrets and with all else the same: the
//! same public inputs, buffers at the same addresses, the same place on the
//! stack, which is ordinary memory of ours, zeroed before and read afterwards.
//! What differs between the two was made from the secret. That is the method of
//! `wavey-rt-core/tests/residue.rs`, without what it knows about AES-GCM.
//!
//! This is about the compiled code. It holds for the compiler, the target, the
//! optimisation level and the inlining that the test was built with: run it with
//! `--release`, which has this workspace's `lto = "thin"`.
//!
//! ```
//! use test_support::residue;
//!
//! let mut out = [0u8; 32];
//! let left = residue::left_behind([[1u8; 32], [2; 32]], |secret| {
//!     for (o, s) in out.iter_mut().zip(secret) {
//!         *o = s.rotate_left(3);
//!     }
//! });
//! residue::assert_none(&left);
//! ```

/// Eight bytes that the two calls did not leave alike.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Left {
    /// How far below the frame that made the call.
    pub depth: usize,
    /// What the first and the second call left there.
    pub bytes: [[u8; 8]; 2],
}

impl Left {
    /// Whether these are a part, at any offset, of something that is no secret,
    /// given for the first call and for the second: a public key or a ciphertext,
    /// say.
    #[must_use]
    pub fn is_part_of(&self, public: [&[u8]; 2]) -> bool {
        let there = |i: usize| public[i].windows(8).any(|w| w == self.bytes[i]);
        there(0) && there(1)
    }

    /// Whether these are a part, at any offset, of a secret, given for the first
    /// call: to find out where they come from.
    #[must_use]
    pub fn first_is_part_of(&self, secret: &[u8]) -> bool {
        secret.windows(8).any(|w| w == self.bytes[0])
    }
}

impl std::fmt::Debug for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b] = self.bytes.map(|b| crate::hex(&b));
        write!(f, "{} down: {a} / {b}", self.depth)
    }
}

/// Makes the call with each of two secrets, at every position of the stack in a
/// cache line, and returns where what they left differs.
///
/// `call` gets the secret by reference, at the same address both times. It must
/// not panic, and must not copy the secret to its own stack: that would be found.
/// What it has to keep goes into a variable outside of it.
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    target_pointer_width = "64"
))]
pub fn left_behind<S: Copy>(secrets: [S; 2], mut call: impl FnMut(&S)) -> Vec<Left> {
    let mut stack = crate::stack::Stack::new();
    let mut now = Box::new(secrets[0]);
    let mut left = Vec::new();
    for position in 0..4 {
        let stacks = [0, 1].map(|i| {
            *now = secrets[i];
            let secret = &*now;
            stack.after(position, || call(secret)).to_vec()
        });
        let [a, b] = stacks.each_ref().map(|s| s.as_chunks::<8>().0);
        assert_eq!(a.len(), b.len());
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            if x != y {
                left.push(Left {
                    depth: 8 * (a.len() - i),
                    bytes: [*x, *y],
                });
            }
        }
    }
    left
}

/// # Panics
///
/// If there is anything in `left`.
#[track_caller]
pub fn assert_none(left: &[Left]) {
    let some = &left[..left.len().min(12)];
    assert!(left.is_empty(), "{} words, first {some:#?}", left.len());
}
