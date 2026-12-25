//! Input in pieces.

use crate::kernels::Kernel;
use crate::portable::IV_BYTES;
use crate::tree::{self, chunk_flags, only_chunk_flags, Nodes, MOST};
use crate::{Cv, Mode, BLOCK_LEN, CHUNK_LEN, STACK};
use core::mem::MaybeUninit;
use secret_bytes::{wipe, wipe_registers, wipe_slice, with_clean_stack};

/// So many subtrees can wait for their neighbour: 2^54 chunks are 2^64 bytes.
const LEVELS: usize = 54;

/// BLAKE3 for input that comes in pieces, with output of any length.
///
/// ```
/// use blake3_simd::Hasher;
///
/// let mut hasher = Hasher::keyed(&[7; 32]);
/// hasher.update(b"in one part ").update(b"or in several");
/// let mut out = [0; 100];
/// hasher.finalize(&mut out);
/// ```
///
/// Where a piece has whole chunks (1024 bytes, counted from the start of the input), those are
/// hashed side by side; small pieces are not. Input that is in memory already is better
/// given to [`crate::keyed_hash`] or [`crate::DeriveKey::derive_parts`]. It is wiped when it is
/// dropped; a move leaves a copy behind.
pub struct Hasher {
    /// The chaining value of the current chunk without `block`.
    cv: Cv,
    /// What is not compressed yet: at the end of the chunk it needs other flags. Zeroes
    /// behind it are not needed.
    block: [u8; BLOCK_LEN],
    len: u8,
    /// How many blocks of the chunk are in `cv`.
    blocks: u8,
    /// How many are on the stack, and how many were at most.
    depth: u8,
    deepest: u8,
    mode: Mode,
    /// The number of the current chunk.
    chunk: u64,
    key: Cv,
    /// The nodes of whole subtrees, the largest first. Of the first `deepest` there is
    /// something in each.
    stack: [MaybeUninit<Cv>; LEVELS],
}

impl Hasher {
    /// The hash function.
    #[must_use]
    pub fn new() -> Self {
        Self::with(&IV_BYTES, Mode::HASH)
    }

    /// The keyed hash.
    #[must_use]
    pub fn keyed(key: &[u8; 32]) -> Self {
        Self::with(key, Mode::KEYED_HASH)
    }

    #[inline]
    pub(crate) fn with(key: &Cv, mode: Mode) -> Self {
        Self {
            cv: *key,
            block: [0; BLOCK_LEN],
            len: 0,
            blocks: 0,
            depth: 0,
            deepest: 0,
            mode,
            chunk: 0,
            key: *key,
            stack: [const { MaybeUninit::uninit() }; LEVELS],
        }
    }

    /// More input.
    pub fn update(&mut self, input: &[u8]) -> &mut Self {
        if input.len() <= BLOCK_LEN - usize::from(self.len) {
            self.keep(input);
        } else if input.len() <= CHUNK_LEN {
            with_clean_stack::<{ STACK.one }, _>(|| self.take(Kernel::detected(), input));
        } else {
            with_clean_stack::<{ STACK.many }, _>(|| self.take(Kernel::detected(), input));
        }
        wipe_registers();
        self
    }

    /// The hash of the input so far, as many bytes of it as `out` holds. The first 32 are
    /// the usual hash; the longer output starts with the shorter one. More input may follow.
    pub fn finalize(&self, out: &mut [u8]) {
        with_clean_stack::<{ STACK.one }, _>(|| self.root(Kernel::detected(), out));
        wipe_registers();
    }

    /// Adds to the block, which has room.
    #[inline(always)]
    fn keep(&mut self, input: &[u8]) {
        let len = usize::from(self.len);
        self.block[len..len + input.len()].copy_from_slice(input);
        self.len += input.len() as u8;
    }

    pub(crate) fn take(&mut self, kernel: Kernel, mut input: &[u8]) {
        while !input.is_empty() {
            // From here on it is certain that more input follows what is there.
            let len = BLOCK_LEN * usize::from(self.blocks) + usize::from(self.len);
            if len == CHUNK_LEN {
                let mut node = [0; 32];
                self.end_of_chunk(kernel, &mut node);
                self.push(kernel, &mut node, 1);
                wipe(&mut node);
            } else if len == 0 && input.len() > CHUNK_LEN {
                // As many chunks as make a whole subtree at this place, without the last.
                let chunks = 1 << ((input.len() - 1) / CHUNK_LEN).ilog2();
                let place = 1 << self.chunk.trailing_zeros().min(MOST.ilog2());
                let chunks = chunks.min(place);
                let (subtree, rest) = input.split_at(chunks * CHUNK_LEN);
                self.subtree(kernel, subtree, chunks);
                input = rest;
            } else {
                let (now, rest) = input.split_at(input.len().min(CHUNK_LEN - len));
                self.part_of_chunk(kernel, now);
                input = rest;
            }
        }
    }

    /// Whole chunks, a power of two of them, and more input behind. Never a part of its
    /// caller, which has less of the stack wiped for a short input: this needs 4 kB for nodes.
    #[inline(never)]
    fn subtree(&mut self, kernel: Kernel, input: &[u8], chunks: usize) {
        let mut node = [0; 32];
        self.node(kernel, input, &mut node);
        self.push(kernel, &mut node, chunks);
    }

    /// The hash of `input`, which is all of it, and more than [`MOST`] chunks.
    pub(crate) fn all(&mut self, kernel: Kernel, input: &[u8], out: &mut [u8]) {
        let (whole, last) =
            input.split_at((input.len() - 1) / (MOST * CHUNK_LEN) * MOST * CHUNK_LEN);
        for input in whole.chunks(MOST * CHUNK_LEN) {
            self.subtree(kernel, input, MOST);
        }
        let mut node = [0; 32];
        self.node(kernel, last, &mut node);
        self.fold(kernel, node, out);
    }

    /// The node over the next chunks, up to [`MOST`].
    fn node(&self, kernel: Kernel, input: &[u8], node: &mut Cv) {
        let (key, mode) = (&self.key, self.mode);
        if input.len() <= CHUNK_LEN {
            kernel.chain(key, input, self.chunk, chunk_flags(mode, true, true), node);
        } else {
            let mut nodes = Nodes::<{ 2 * MOST }>::EMPTY;
            let top = tree::below_top(kernel, key, mode, input, self.chunk, &mut nodes);
            tree::parent(kernel, key, mode, top, node);
        }
    }

    /// Puts the node of the next `chunks` chunks on the stack, after all that can be merged
    /// with it: one for each bit that is zero at the end of the number of subtrees so far.
    fn push(&mut self, kernel: Kernel, node: &mut Cv, chunks: usize) {
        debug_assert!(chunks.is_power_of_two());
        self.chunk += chunks as u64;
        for _ in 0..(self.chunk >> chunks.trailing_zeros()).trailing_zeros() {
            self.depth -= 1;
            let children = [*self.waiting(usize::from(self.depth)), *node];
            tree::parent(kernel, &self.key, self.mode, &children, node);
        }
        self.stack[usize::from(self.depth)].write(*node);
        self.depth += 1;
        self.deepest = self.deepest.max(self.depth);
        (self.cv, self.blocks, self.len) = (self.key, 0, 0);
    }

    /// Node `i` of the stack.
    #[inline(always)]
    fn waiting(&self, i: usize) -> &Cv {
        assert!(i < usize::from(self.deepest));
        // SAFETY: the first `deepest` have been written.
        unsafe { self.stack[i].assume_init_ref() }
    }

    /// Input that fits into the current chunk. The last block of it is kept.
    fn part_of_chunk(&mut self, kernel: Kernel, mut input: &[u8]) {
        if self.len > 0 {
            let room = BLOCK_LEN - usize::from(self.len);
            let (now, rest) = input.split_at(input.len().min(room));
            self.keep(now);
            input = rest;
            if input.is_empty() {
                return;
            }
            self.compress(kernel, None);
        }
        let (now, last) = input.split_at((input.len() - 1) / BLOCK_LEN * BLOCK_LEN);
        if !now.is_empty() {
            self.compress(kernel, Some(now));
        }
        self.keep(last);
    }

    /// Compresses whole blocks that are not the last of the chunk: those given, or the one
    /// that was kept.
    fn compress(&mut self, kernel: Kernel, input: Option<&[u8]>) {
        let input = input.unwrap_or(&self.block);
        let flags = chunk_flags(self.mode, self.blocks == 0, false);
        let mut next = [0; 32];
        kernel.chain(&self.cv, input, self.chunk, flags, &mut next);
        self.blocks += (input.len() / BLOCK_LEN) as u8;
        self.cv = next;
        self.len = 0;
    }

    /// What is left of the current chunk.
    #[inline(always)]
    fn kept(&self) -> &[u8] {
        &self.block[..usize::from(self.len)]
    }

    /// The node of the current chunk.
    fn end_of_chunk(&self, kernel: Kernel, node: &mut Cv) {
        let flags = chunk_flags(self.mode, self.blocks == 0, true);
        kernel.chain(&self.cv, self.kept(), self.chunk, flags, node);
    }

    pub(crate) fn root(&self, kernel: Kernel, out: &mut [u8]) {
        if self.depth == 0 {
            let flags = only_chunk_flags(self.mode, self.blocks == 0);
            return tree::output(kernel, &self.cv, self.kept(), flags, out);
        }
        let mut node = [0; 32];
        self.end_of_chunk(kernel, &mut node);
        self.fold(kernel, node, out);
    }

    /// The hash, if `node` is that of all that is not on the stack, on which there is something.
    fn fold(&self, kernel: Kernel, node: Cv, out: &mut [u8]) {
        let mut children = [[0; 32], node];
        for i in (1..usize::from(self.depth)).rev() {
            children[0] = *self.waiting(i);
            let mut node = [0; 32];
            tree::parent(kernel, &self.key, self.mode, &children, &mut node);
            children[1] = node;
        }
        children[0] = *self.waiting(0);
        tree::root(kernel, &self.key, self.mode, &children, out);
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Hasher {
    fn drop(&mut self) {
        wipe(&mut self.cv);
        wipe(&mut self.block);
        wipe(&mut self.key);
        wipe_slice(&mut self.stack[..usize::from(self.deepest)]);
    }
}

/// Does not say what is in it.
impl core::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hasher(..)")
    }
}
