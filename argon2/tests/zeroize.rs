//! Regression test for zeroization of Argon2 working memory.
//!
//! Verifies that the block allocation owned by `hash_password_into` contains
//! only zeroes when it is released while the `zeroize` feature is enabled.

#![cfg(all(feature = "alloc", feature = "zeroize"))]
#![allow(clippy::unwrap_used, reason = "tests")]

use argon2::{Algorithm, Argon2, Params, Version};
use core::{
    alloc::{GlobalAlloc, Layout},
    slice,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::alloc::System;

const MEMORY_BLOCKS: usize = 8;
const BLOCK_SIZE: usize = 1024;
const ALLOCATION_SIZE: usize = MEMORY_BLOCKS * BLOCK_SIZE;

static ARMED: AtomicBool = AtomicBool::new(false);
static CHECKED: AtomicUsize = AtomicUsize::new(0);
static NONZERO_BYTES: AtomicUsize = AtomicUsize::new(0);

struct CheckingAllocator;

// SAFETY: delegates all allocation operations to the system allocator without
// changing pointer or layout semantics.
unsafe impl GlobalAlloc for CheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is forwarded unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) && layout.size() == ALLOCATION_SIZE && layout.align() == 64
        {
            // SAFETY: the caller guarantees `ptr` is valid for `layout.size()`
            // bytes until the inner deallocator is invoked.
            let bytes = unsafe { slice::from_raw_parts(ptr, layout.size()) };
            let nonzero = bytes.iter().filter(|&&byte| byte != 0).count();
            CHECKED.fetch_add(1, Ordering::SeqCst);
            NONZERO_BYTES.fetch_add(nonzero, Ordering::SeqCst);
        }

        // SAFETY: `ptr` and `layout` are forwarded unchanged to the system
        // allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CheckingAllocator = CheckingAllocator;

#[test]
fn hash_password_into_zeroizes_blocks_before_dealloc() {
    let params = Params::new(u32::try_from(MEMORY_BLOCKS).unwrap(), 1, 1, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0u8; 32];

    CHECKED.store(0, Ordering::SeqCst);
    NONZERO_BYTES.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let result = argon2.hash_password_into(b"password", b"somesalt", &mut output);
    ARMED.store(false, Ordering::SeqCst);

    assert!(result.is_ok());
    assert_eq!(CHECKED.load(Ordering::SeqCst), 1);
    assert_eq!(NONZERO_BYTES.load(Ordering::SeqCst), 0);
}
