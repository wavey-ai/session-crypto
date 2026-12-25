//! The portable kernel: GCM (SP 800-38D) on [`aes`] and [`ghash`], for
//! processors without AES instructions.
//!
//! Unlike the fast kernels, it does not decrypt until the tag is verified: a
//! forgery leaves no plaintext anywhere, not even for the duration of the call.
//! Expanded keys and hash powers live in the key; the states, keystream and
//! partial products that it makes on the way are on the stack, and each call
//! overwrites them before it returns ([`STACK`]).

mod aes;
mod ghash;

use crate::kernel::{Imp, Nonce, Ops, Store};
use aes::{Native, RoundKeys};
use ghash::Power;

/// The key material of the portable kernel.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct KeyData {
    round_keys: RoundKeys<Native>,
    powers: [Power; 8],
}

/// How many bytes of the stack a call may use, which it overwrites before it
/// returns. The x86-64 release build uses about 1.4 KiB below the wipe (frame
/// sizes read from its code: 920 bytes for the body of `seal`, 392 for
/// `Hash::bytes`, and saved registers); other builds differ, and
/// `tests/residue.rs` finds what a deeper one leaves behind.
const STACK: usize = 4096;

/// This kernel's entry for the table of kernels.
pub(crate) static KERNEL: Imp = Imp {
    name: "portable",
    automatic: || true,
    supported: || true,
    ops: Ops {
        setup,
        seal,
        open,
        #[cfg(test)]
        keystream: None,
    },
};

/// # Safety
///
/// `store` is valid for writes of a whole `Store`.
unsafe fn setup(store: *mut Store, key: &[u8; 32]) {
    // SAFETY: the caller's contract; all zeroes is a valid `KeyData`, and it
    // is overwritten whole below.
    let k = unsafe { &mut (*store).soft };
    let mut round_keys = [[0u8; 16]; 15];
    aes::schedule(key, &mut round_keys);
    aes::expand(&round_keys, &mut k.round_keys);
    secret_bytes::wipe(&mut round_keys);
    let mut h = [[0u8; 16]; 8];
    aes::encrypt(&k.round_keys, &mut h);
    ghash::powers(u128::from_be_bytes(h[0]), &mut k.powers);
    secret_bytes::wipe(&mut h);
}

/// The nonce in bytes.
#[inline(always)]
fn nonce_bytes(nonce: Nonce) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&nonce.0.to_le_bytes());
    n[8..].copy_from_slice(&nonce.1.to_le_bytes());
    n
}

/// Eight blocks of keystream, `AES_K(nonce || counter + i)`.
#[inline(always)]
fn keystream(k: &KeyData, nonce: &[u8; 12], counter: u32, out: &mut [[u8; 16]; 8]) {
    for (i, block) in out.iter_mut().enumerate() {
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.wrapping_add(i as u32).to_be_bytes());
    }
    aes::encrypt(&k.round_keys, out);
}

/// GHASH over whole groups of eight blocks with one reduction each: the blocks
/// are collected here until there are eight, or until the end.
struct Hash<'a> {
    powers: &'a [Power; 8],
    y: u128,
    blocks: [[u8; 16]; 8],
    count: usize,
}

impl<'a> Hash<'a> {
    fn new(powers: &'a [Power; 8]) -> Self {
        Hash {
            powers,
            y: 0,
            blocks: [[0; 16]; 8],
            count: 0,
        }
    }

    #[inline(always)]
    fn block(&mut self, block: [u8; 16]) {
        self.blocks[self.count] = block;
        self.count += 1;
        if self.count == 8 {
            self.y = ghash::group(self.powers, self.y, &self.blocks, 8);
            self.count = 0;
        }
    }

    /// `bytes`, the last block filled up with zeroes.
    fn bytes(&mut self, bytes: &[u8]) {
        let (whole, rest) = bytes.as_chunks::<16>();
        for block in whole {
            self.block(*block);
        }
        if !rest.is_empty() {
            let mut last = [0u8; 16];
            last[..rest.len()].copy_from_slice(rest);
            self.block(last);
        }
    }

    /// The hash after the lengths block.
    fn finish(mut self, aad_len: usize, len: usize) -> u128 {
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad_len as u64) << 3).to_be_bytes());
        lengths[8..].copy_from_slice(&((len as u64) << 3).to_be_bytes());
        self.block(lengths);
        if self.count > 0 {
            self.y = ghash::group(self.powers, self.y, &self.blocks, self.count);
        }
        self.y
    }
}

/// Encrypts or decrypts `len` bytes from `src` to `dst`, starting with data
/// block 0 (counter 2), with the keystream of counters 1 to 8 in `first`, and
/// hands each ciphertext block to `hash` if there is one.
///
/// # Safety
///
/// As `Ops::seal`.
#[inline(always)]
unsafe fn ctr(
    k: &KeyData,
    nonce: &[u8; 12],
    first: &[[u8; 16]; 8],
    src: *const u8,
    dst: *mut u8,
    len: usize,
    mut hash: Option<&mut Hash<'_>>,
) {
    let mut ks = *first;
    let mut used = 1;
    let mut counter = 1u32;
    let mut done = 0;
    while done < len {
        if used == 8 {
            counter = counter.wrapping_add(8);
            keystream(k, nonce, counter, &mut ks);
            used = 0;
        }
        let n = if len - done < 16 { len - done } else { 16 };
        let mut block = [0u8; 16];
        // SAFETY: `done + n <= len`, within both ranges, which are identical or
        // disjoint: this block is read whole before it is written.
        unsafe {
            core::ptr::copy_nonoverlapping(src.add(done), block.as_mut_ptr(), n);
        }
        for (b, s) in block.iter_mut().zip(&ks[used]) {
            *b ^= s;
        }
        // SAFETY: as above.
        unsafe {
            core::ptr::copy_nonoverlapping(block.as_ptr(), dst.add(done), n);
        }
        if let Some(hash) = hash.as_deref_mut() {
            // The ciphertext, with zeroes after a last block that is short.
            for b in &mut block[n..] {
                *b = 0;
            }
            hash.block(block);
        }
        used += 1;
        done += n;
    }
}

/// # Safety
///
/// As `Ops::seal`, with a store that `setup` made.
unsafe fn seal(
    store: &Store,
    nonce: Nonce,
    aad: &[u8],
    src: *const u8,
    dst: *mut u8,
    len: usize,
) -> [u8; 16] {
    // SAFETY: `setup` made the `soft` field.
    let k = unsafe { &store.soft };
    let mut tag = [0u8; 16];
    secret_bytes::with_clean_stack::<STACK, _>(|| {
        let nonce = nonce_bytes(nonce);
        let mut first = [[0u8; 16]; 8];
        keystream(k, &nonce, 1, &mut first);
        let mut hash = Hash::new(&k.powers);
        hash.bytes(aad);
        // SAFETY: the caller's contract.
        unsafe { ctr(k, &nonce, &first, src, dst, len, Some(&mut hash)) };
        let y = hash.finish(aad.len(), len) ^ u128::from_be_bytes(first[0]);
        tag = y.to_be_bytes();
    });
    tag
}

/// # Safety
///
/// As `Ops::open`, with a store that `setup` made.
unsafe fn open(
    store: &Store,
    nonce: Nonce,
    aad: &[u8],
    src: *const u8,
    dst: *mut u8,
    len: usize,
    tag: &[u8; 16],
) -> bool {
    // SAFETY: `setup` made the `soft` field.
    let k = unsafe { &store.soft };
    secret_bytes::with_clean_stack::<STACK, _>(|| {
        let nonce = nonce_bytes(nonce);
        let mut first = [[0u8; 16]; 8];
        keystream(k, &nonce, 1, &mut first);
        let mut hash = Hash::new(&k.powers);
        hash.bytes(aad);
        // SAFETY: `src` is readable for `len` bytes.
        hash.bytes(unsafe { core::slice::from_raw_parts(src, len) });
        let y = hash.finish(aad.len(), len) ^ u128::from_be_bytes(first[0]);
        // Whether the message is authentic is not secret: the caller learns it,
        // and so does whoever sent it, from what the receiver does next.
        if !secret_bytes::Mask::equal_bytes(&y.to_be_bytes(), tag).declassify() {
            if !core::ptr::eq(src, dst) {
                // SAFETY: `dst` is writable for `len` bytes.
                unsafe { dst.write_bytes(0, len) };
            }
            return false;
        }
        // SAFETY: the caller's contract.
        unsafe { ctr(k, &nonce, &first, src, dst, len, None) };
        true
    })
}

#[cfg(test)]
mod tests {
    use super::aes::{self, Plane, Wide};

    /// The S-box by its definition (FIPS 197 §5.1.1): the inverse in GF(2^8)
    /// as `x^254`, then the affine map.
    fn sbox(x: u8) -> u8 {
        let mul = |mut a: u8, mut b: u8| {
            let mut r = 0;
            while b != 0 {
                if b & 1 != 0 {
                    r ^= a;
                }
                a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
                b >>= 1;
            }
            r
        };
        let mut inv = 1;
        for _ in 0..254 {
            inv = mul(inv, x);
        }
        // b_i + b_(i+4) + b_(i+5) + b_(i+6) + b_(i+7) + c_i.
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn s_box_circuit_for_all_bytes() {
        assert_eq!((sbox(0), sbox(1), sbox(0x53)), (0x63, 0x7c, 0xed));
        for x in 0..=255u8 {
            let mut planes = [0u8; 8];
            for (i, p) in planes.iter_mut().enumerate() {
                *p = 0u8.wrapping_sub((x >> i) & 1);
            }
            aes::sub_bytes(&mut planes);
            let mut y = 0x63;
            for (i, p) in planes.iter().enumerate() {
                y ^= (p & 1) << i;
                assert!(*p == 0 || *p == 0xff);
            }
            assert_eq!(y, sbox(x), "{x:#04x}");
        }
    }

    fn encrypt_one<P: Plane>(key: &[u8; 32], block: [u8; 16]) -> [u8; 16] {
        let mut rk = [[0u8; 16]; 15];
        aes::schedule(key, &mut rk);
        let mut keys = [[P::broadcast(&[0; 16])[0]; 8]; 15];
        aes::expand(&rk, &mut keys);
        let mut blocks = [[0u8; 16]; 8];
        for (i, b) in blocks.iter_mut().enumerate() {
            *b = block;
            b[0] ^= i as u8;
        }
        aes::encrypt(&keys, &mut blocks);
        // Every block is one of its own: block i was the input with byte 0
        // changed, and comes out different from block 0.
        for b in &blocks[1..] {
            assert_ne!(*b, blocks[0]);
        }
        blocks[0]
    }

    /// FIPS 197 appendix C.3.
    #[test]
    fn fips_197_c3() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let cipher = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        assert_eq!(encrypt_one::<Wide>(&key, plain), cipher);
        assert_eq!(encrypt_one::<aes::Native>(&key, plain), cipher);
    }

    /// FIPS 197 appendix A.3: the key expansion of AES-256.
    #[test]
    fn fips_197_a3() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let mut rk = [[0u8; 16]; 15];
        aes::schedule(&key, &mut rk);
        // w[56..60].
        assert_eq!(
            rk[14],
            [
                0xfe, 0x48, 0x90, 0xd1, 0xe6, 0x18, 0x8d, 0x0b, 0x04, 0x6d, 0xf3, 0x44, 0x70, 0x6c,
                0x63, 0x1e
            ]
        );
    }

    /// An operation on eight blocks.
    type Op = dyn Fn(&[[u8; 16]; 8]) -> [[u8; 16]; 8];

    /// The vector planes and the integer ones agree on every operation.
    #[test]
    fn planes_agree() {
        let blocks: [[u8; 16]; 8] =
            core::array::from_fn(|b| core::array::from_fn(|i| (b * 37 + i * 101 + 5) as u8));
        let check = |f: &Op, g: &Op| {
            assert_eq!(f(&blocks), g(&blocks));
        };
        fn via<P: Plane>(blocks: &[[u8; 16]; 8], op: impl Fn(P) -> P) -> [[u8; 16]; 8] {
            let planes = P::pack(blocks).map(op);
            let mut out = [[0; 16]; 8];
            P::unpack(&planes, &mut out);
            out
        }
        check(&|b| via::<Wide>(b, |p| p), &|b| {
            via::<aes::Native>(b, |p| p)
        });
        assert_eq!(via::<Wide>(&blocks, |p| p), blocks);
        check(&|b| via::<Wide>(b, Wide::rho::<1>), &|b| {
            via::<aes::Native>(b, aes::Native::rho::<1>)
        });
        check(&|b| via::<Wide>(b, Wide::rho::<2>), &|b| {
            via::<aes::Native>(b, aes::Native::rho::<2>)
        });
        check(&|b| via::<Wide>(b, Wide::rho::<3>), &|b| {
            via::<aes::Native>(b, aes::Native::rho::<3>)
        });
        check(&|b| via::<Wide>(b, Wide::rho2::<1>), &|b| {
            via::<aes::Native>(b, aes::Native::rho2::<1>)
        });
        check(&|b| via::<Wide>(b, Wide::last), &|b| {
            via::<aes::Native>(b, aes::Native::last)
        });
        // rho by one row and one column, by its definition on the state.
        let moved = via::<Wide>(&blocks, Wide::rho::<1>);
        for (b, m) in blocks.iter().zip(&moved) {
            for r in 0..4 {
                for c in 0..4 {
                    assert_eq!(m[r + 4 * c], b[(r + 1) % 4 + 4 * ((c + 1) % 4)]);
                }
            }
        }
    }
}
