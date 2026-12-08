//! A bump allocator that never frees, with counters, for measurement. The heap region is whatever
//! the transaction's compute budget gives; an allocation past `MAX_HEAP_BYTES` returns null (the
//! program aborts), and one past the real region faults. Either way the run fails, never passes.

#[cfg(target_os = "solana")]
mod sbf {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ptr::null_mut;

    use solana_program_entrypoint::HEAP_START_ADDRESS;

    /// The largest heap the harness requests (1 GiB); the real limit is the VM's region.
    const MAX_HEAP_BYTES: usize = 1 << 30;

    #[repr(C)]
    pub struct Header {
        pub next: usize,
        pub live: usize,
        pub peak_live: usize,
        pub count: usize,
        /// Peak of live bytes since the last `mark`.
        pub part_peak: usize,
    }

    pub fn header() -> &'static mut Header {
        // The heap starts zeroed, so `next == 0` marks the first call.
        let hdr = unsafe { &mut *(HEAP_START_ADDRESS as usize as *mut Header) };
        if hdr.next == 0 {
            hdr.next = HEAP_START_ADDRESS as usize + core::mem::size_of::<Header>();
        }
        hdr
    }

    pub struct Bump;

    unsafe impl GlobalAlloc for Bump {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let hdr = header();
            let start = (hdr.next + layout.align() - 1) & !(layout.align() - 1);
            let Some(end) = start.checked_add(layout.size()) else { return null_mut() };
            if end > HEAP_START_ADDRESS as usize + MAX_HEAP_BYTES {
                return null_mut();
            }
            hdr.next = end;
            hdr.live += layout.size();
            hdr.peak_live = hdr.peak_live.max(hdr.live);
            hdr.part_peak = hdr.part_peak.max(hdr.live);
            hdr.count += 1;
            start as *mut u8
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, layout: Layout) {
            let hdr = header();
            hdr.live = hdr.live.saturating_sub(layout.size());
        }
    }

    #[cfg(not(feature = "no-entrypoint"))]
    #[global_allocator]
    static ALLOCATOR: Bump = Bump;
}

/// Logs the heap's high-water mark (never freed, so the region a run needs), the peak of live bytes
/// (what a freeing allocator would need) and the number of allocations.
pub fn log_stats() {
    #[cfg(target_os = "solana")]
    {
        let hdr = sbf::header();
        solana_msg::msg!(
            "heap: used_bytes={} peak_live_bytes={} allocations={}",
            hdr.next - solana_program_entrypoint::HEAP_START_ADDRESS as usize,
            hdr.peak_live,
            hdr.count
        );
    }
}

/// Live bytes now and the peak of live bytes since the previous call, for the part that just ended.
pub fn mark() -> (usize, usize) {
    #[cfg(target_os = "solana")]
    {
        let hdr = sbf::header();
        let peak = hdr.part_peak.max(hdr.live);
        hdr.part_peak = hdr.live;
        (hdr.live, peak)
    }
    #[cfg(not(target_os = "solana"))]
    (0, 0)
}
