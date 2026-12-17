//! Secure zeroization of temporary secrets.
//!
//! Volatile writes plus a compiler fence ensure the stores are not optimized
//! away. Used for small secret buffers — unwrapped keys, dedicated keys, HLS
//! challenges, AES round keys — and, behind the `wipe-rx` feature, the receive
//! buffer.

/// Zero `buf` with volatile writes and a compiler fence.
#[inline(never)]
pub(crate) fn secure_wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned `u8` pointer; `write_volatile`
        // guarantees the store is not removed as dead.
        unsafe { core::ptr::write_volatile(byte as *mut u8, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
