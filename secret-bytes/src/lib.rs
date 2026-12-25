//! What every crate of this workspace needs to handle secrets. **Not audited.**
//!
//! * [`Mask`]: a yes or no that may be secret, made by comparing and used to
//!   select, assign and swap, without a branch or an index on it.
//! * [`wipe`], [`Secret`], [`Wiping`], [`with_clean_stack`]: overwriting secrets
//!   that are no longer needed.
//! * [`fill_random`]: random bytes from the operating system, or an error.
//! * [`memcheck`]: tells valgrind which memory is secret, so that it reports a
//!   branch or an index on it. Empty functions but in builds made for that.
//!
//! # Rules this crate cannot enforce
//!
//! * The *lengths* of slices are public everywhere.
//! * Moving or copying a [`Secret`] leaves the bytes it had where it was. Make it
//!   where it is to stay, [`Secret::zeroed`], and have functions fill it through
//!   `&mut`. A key that has to move goes on the heap: `Box<Secret<T>>`.
//! * What is wiped is memory. Registers are not, nor what a function put on the
//!   stack because it ran out of registers; for that there is
//!   [`with_clean_stack`].

mod ct;
pub mod memcheck;
mod random;
mod wipe;

pub use ct::{opaque, Mask, Word};
pub use random::{fill_random, RandomError};
pub use wipe::{wipe, wipe_slice, wipe_stack, with_clean_stack, Plain, Secret, Wiping};
