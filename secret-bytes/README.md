# secret-bytes

What every crate of this workspace needs to handle secrets:

- `Mask`: comparing, selecting, swapping and looking up without a branch or an
  index on a secret, also after the optimiser has been over it;
- `wipe`, `wipe_slice`, `Secret`, `Wiping`, `with_clean_stack`, `wipe_registers`:
  overwriting secrets that are no longer needed;
- `fill_random`: random bytes from the operating system, or an error. No other
  source;
- `memcheck`: marks memory as secret, so that valgrind reports a branch or an
  index on it. Empty in normal builds.

Comparing, selecting and looking up need no stack of their own, so they leave nothing
there: `tests/residue.rs`. One exception is known: built for size, without LTO and with
Rust 1.92, `Mask::look_up` leaves its index. Run it inside `with_clean_stack`, as
x25519-simd does, the only crate here that uses it.

No dependencies, not even `libc`: the few functions of the operating system are
declared here. **Not audited.**

What has been looked at, and how to do it again, is in the
[README of the workspace](../README.md).
