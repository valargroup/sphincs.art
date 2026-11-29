//! Local Nano S Plus benchmark adapter for the upstream compression routine.

use super::{MASTER_SECRET_LEN, N, PREFIX_LEN};
use core::arch::global_asm;

global_asm!(
    include_str!(env!("LEAN192_THUMB2_ASM")),
    ".text",
    ".global lean192_sha256_k_address",
    ".type lean192_sha256_k_address, %function",
    ".thumb_func",
    "lean192_sha256_k_address:",
    "adr.w r0, sha256_k",
    "bx lr",
    ".size lean192_sha256_k_address, . - lean192_sha256_k_address",
    options(raw)
);

unsafe extern "C" {
    fn lean192_sha256_k_address() -> *const [u32; 65];
    fn sha256_compress_asm(state: *mut u32, block: *const u32, constants: *const u32);
}

pub(super) fn round_constants() -> [u32; 65] {
    // SAFETY: the PC-relative lookup returns the imported assembly's aligned flash table
    // of 64 words and a zero sentinel. The caller retains this copy in RAM.
    unsafe { *lean192_sha256_k_address() }
}

#[repr(align(4))]
struct Blocks([[u8; 64]; 2]);

/// Standard SHA-256 padding for the two supported addressed input lengths.
pub(super) fn hash_short<const L: usize>(
    prefix: &[u8; PREFIX_LEN],
    payload: &[u8],
    constants: &[u32; 65],
) -> [u8; L] {
    debug_assert!(matches!(payload.len(), N | MASTER_SECRET_LEN));
    const {
        assert!(PREFIX_LEN + N >= 56);
        assert!(PREFIX_LEN + MASTER_SECRET_LEN < 120);
    }
    let length = PREFIX_LEN + payload.len();
    let mut blocks = Blocks([[0; 64]; 2]);
    let bytes = blocks.0.as_flattened_mut();
    bytes[..PREFIX_LEN].copy_from_slice(prefix);
    bytes[PREFIX_LEN..length].copy_from_slice(payload);
    bytes[length] = 0x80;
    bytes[120..].copy_from_slice(&(length as u64 * 8).to_be_bytes());

    let mut state = sha256::IV;
    for block in &blocks.0 {
        // SAFETY: the state, blocks and constants meet the routine's size and alignment
        // requirements. It reads the block and constants and updates only the state.
        unsafe {
            sha256_compress_asm(state.as_mut_ptr(), block.as_ptr().cast(), constants.as_ptr());
        }
    }
    let mut digest = [0; 32];
    for (word, bytes) in state.iter().zip(digest.chunks_exact_mut(4)) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    digest[..L].try_into().expect("requested SHA-256 length")
}
