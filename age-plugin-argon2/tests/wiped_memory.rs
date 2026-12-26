//! What a key derivation leaves in the memory it frees. The allocator below
//! looks at each large block on its way out, so the test has a process of
//! its own.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use age::{Identity, Recipient};
use age_core::format::FileKey;
use age_plugin_argon2::{Argon2Params, Argon2idIdentity, Argon2idRecipient};

/// Argon2's memory in the test, in KiB. Nothing else allocates this much.
const M_COST: u32 = 1024;
const LARGE: usize = 1024 * 1024;

static FREED: AtomicUsize = AtomicUsize::new(0);
static FREED_WITH_DATA: AtomicUsize = AtomicUsize::new(0);

struct Watch;

// SAFETY: every call goes to the system allocator with the same arguments.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so `dealloc` never reads memory nobody wrote.
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() >= LARGE {
            FREED.fetch_add(1, Ordering::SeqCst);
            // SAFETY: the block is still allocated, and `alloc` zeroed it.
            let block = std::slice::from_raw_parts(ptr, layout.size());
            if block.iter().any(|&byte| byte != 0) {
                FREED_WITH_DATA.fetch_add(1, Ordering::SeqCst);
            }
        }
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static WATCH: Watch = Watch;

#[test]
fn argon2_memory_is_wiped_before_it_is_freed() {
    drop(vec![1u8; LARGE]);
    let seen = || {
        (
            FREED.swap(0, Ordering::SeqCst),
            FREED_WITH_DATA.swap(0, Ordering::SeqCst),
        )
    };
    assert_eq!(seen(), (1, 1), "the allocator reports a block with data");

    let params = Argon2Params::new(M_COST, 1, 1).unwrap();
    let file_key = FileKey::new(Box::new([42; 16]));
    let (stanzas, _) = Argon2idRecipient::new(b"password", params)
        .wrap_file_key(&file_key)
        .unwrap();
    let identity = Argon2idIdentity::new(b"password");
    assert!(identity.unwrap_stanza(&stanzas[0]).unwrap().is_ok());
    assert_eq!(seen(), (2, 0), "one derivation each");
}
