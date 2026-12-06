//! Minimal zero-static freeing allocator for Solana SBF.
//!
//! Solana's default `BumpAllocator` hardcodes `HEAP_LENGTH = 32 KiB` and never
//! frees memory, so requesting a larger heap frame via
//! `ComputeBudgetInstruction::request_heap_frame` has no effect with the
//! default allocator. This allocator bumps upward from `HEAP_START_ADDRESS` up
//! to `MAX_HEAP_BYTES` (256 KiB, Solana's `MAX_HEAP_FRAME_BYTES`) and maintains
//! an address-sorted, coalescing free list stored entirely inside the runtime
//! heap region (no writable `.data`/`.bss` statics).
//!
//! Because SBF programs cannot query the transaction's requested heap frame size
//! at runtime, bounds are checked against the fixed 256 KiB ceiling and callers
//! must request a sufficient fixed heap frame (at least 96 KiB for `small` and
//! 192 KiB for `cairo-defaults`, measured as upper bounds in 32 KiB steps). If
//! a transaction requests a smaller heap frame, any write past the mapped region
//! triggers a Solana VM access violation and aborts the transaction (fails closed).

#[cfg(target_os = "solana")]
mod sbf_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ptr::null_mut;
    use solana_program_entrypoint::HEAP_START_ADDRESS;

    const MAX_HEAP_BYTES: usize = 256 * 1024;
    const MIN_SPLIT_SIZE: usize = 64;

    #[repr(C, align(16))]
    struct HeapHeader {
        bump: usize,
        free_head: usize,
        peak_bump_bytes: usize,
        live_bytes: usize,
        peak_live_bytes: usize,
        total_alloc_bytes: usize,
        alloc_count: usize,
        _pad: usize,
    }

    #[repr(C)]
    struct FreeNode {
        size: usize,
        next: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BlockMeta {
        raw_start: usize,
        raw_size: usize,
    }

    const HEADER_SIZE: usize = core::mem::size_of::<HeapHeader>();
    const META_SIZE: usize = core::mem::size_of::<BlockMeta>();

    #[inline]
    fn align_up(addr: usize, align: usize) -> usize {
        (addr + align - 1) & !(align - 1)
    }

    #[inline]
    unsafe fn header() -> &'static mut HeapHeader {
        let hdr = unsafe { &mut *(HEAP_START_ADDRESS as usize as *mut HeapHeader) };
        if hdr.bump == 0 {
            hdr.bump = HEAP_START_ADDRESS as usize + HEADER_SIZE;
            hdr.peak_bump_bytes = HEADER_SIZE;
        }
        hdr
    }

    /// Snapshot of heap usage for spike measurements.
    #[derive(Clone, Copy, Debug)]
    pub struct HeapStats {
        pub peak_bump_bytes: usize,
        pub peak_live_bytes: usize,
        pub total_alloc_bytes: usize,
        pub alloc_count: usize,
    }

    pub fn stats() -> HeapStats {
        let hdr = unsafe { header() };
        HeapStats {
            peak_bump_bytes: hdr.peak_bump_bytes,
            peak_live_bytes: hdr.peak_live_bytes,
            total_alloc_bytes: hdr.total_alloc_bytes,
            alloc_count: hdr.alloc_count,
        }
    }

    pub struct FreeListAllocator;

    unsafe impl GlobalAlloc for FreeListAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let hdr = unsafe { header() };
            let align = layout.align().max(16);
            let size = layout.size().max(1);

            // 1. First-fit search in the address-sorted free list.
            let mut prev_ptr: *mut usize = &mut hdr.free_head as *mut usize;
            let mut cur = hdr.free_head;
            while cur != 0 {
                let node = unsafe { &*(cur as *const FreeNode) };
                let node_size = node.size;
                let node_next = node.next;

                let user_start = align_up(cur + META_SIZE, align);
                let user_end = match user_start.checked_add(size) {
                    Some(e) => align_up(e, 16),
                    None => return null_mut(),
                };
                let block_end = cur + node_size;

                if user_end <= block_end {
                    let remainder = block_end - user_end;
                    let used_size = if remainder >= MIN_SPLIT_SIZE {
                        let split_addr = user_end;
                        unsafe {
                            *(split_addr as *mut FreeNode) = FreeNode {
                                size: remainder,
                                next: node_next,
                            };
                            *prev_ptr = split_addr;
                        }
                        user_end - cur
                    } else {
                        unsafe {
                            *prev_ptr = node_next;
                        }
                        node_size
                    };

                    let meta_ptr = (user_start - META_SIZE) as *mut BlockMeta;
                    unsafe {
                        *meta_ptr = BlockMeta {
                            raw_start: cur,
                            raw_size: used_size,
                        };
                    }

                    hdr.alloc_count += 1;
                    hdr.total_alloc_bytes += used_size;
                    hdr.live_bytes += used_size;
                    if hdr.live_bytes > hdr.peak_live_bytes {
                        hdr.peak_live_bytes = hdr.live_bytes;
                    }
                    return user_start as *mut u8;
                }

                prev_ptr = unsafe { &mut (*(cur as *mut FreeNode)).next as *mut usize };
                cur = node_next;
            }

            // 2. Bump upward from `hdr.bump`.
            let raw_start = align_up(hdr.bump, 16);
            let user_start = align_up(raw_start + META_SIZE, align);
            let raw_end = match user_start.checked_add(size) {
                Some(e) => align_up(e, 16),
                None => return null_mut(),
            };
            let heap_limit = HEAP_START_ADDRESS as usize + MAX_HEAP_BYTES;
            if raw_end > heap_limit {
                return null_mut();
            }

            let raw_size = raw_end - raw_start;
            hdr.bump = raw_end;
            let bump_used = raw_end - HEAP_START_ADDRESS as usize;
            if bump_used > hdr.peak_bump_bytes {
                hdr.peak_bump_bytes = bump_used;
            }

            let meta_ptr = (user_start - META_SIZE) as *mut BlockMeta;
            unsafe {
                *meta_ptr = BlockMeta {
                    raw_start,
                    raw_size,
                };
            }

            hdr.alloc_count += 1;
            hdr.total_alloc_bytes += raw_size;
            hdr.live_bytes += raw_size;
            if hdr.live_bytes > hdr.peak_live_bytes {
                hdr.peak_live_bytes = hdr.live_bytes;
            }
            user_start as *mut u8
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if ptr.is_null() {
                return;
            }
            let hdr = unsafe { header() };
            let meta = unsafe { *((ptr as usize - META_SIZE) as *const BlockMeta) };
            let start = meta.raw_start;
            let mut size = meta.raw_size;
            hdr.live_bytes = hdr.live_bytes.saturating_sub(size);

            // Insert into address-sorted free list and coalesce with neighbors.
            let mut prev: usize = 0;
            let mut cur = hdr.free_head;
            while cur != 0 && cur < start {
                prev = cur;
                cur = unsafe { (*(cur as *const FreeNode)).next };
            }

            // Coalesce with next block if adjacent.
            let mut next = cur;
            if next != 0 && start + size == next {
                let next_node = unsafe { &*(next as *const FreeNode) };
                size += next_node.size;
                next = next_node.next;
            }

            // Coalesce with prev block if adjacent.
            if prev != 0 {
                let prev_node = unsafe { &mut *(prev as *mut FreeNode) };
                if prev + prev_node.size == start {
                    prev_node.size += size;
                    prev_node.next = next;
                    // Also reclaim trailing free block back into bump pointer.
                    if next == 0 && prev + prev_node.size == hdr.bump {
                        hdr.bump = prev;
                        // Unlink prev from the tail of the list.
                        let mut p: *mut usize = &mut hdr.free_head as *mut usize;
                        while unsafe { *p } != 0 && unsafe { *p } != prev {
                            p = unsafe { &mut (*(*p as *mut FreeNode)).next as *mut usize };
                        }
                        if unsafe { *p } == prev {
                            unsafe { *p = 0 };
                        }
                    }
                    return;
                }
            }

            // If this freed block sits right at the bump frontier, shrink bump directly.
            if next == 0 && start + size == hdr.bump {
                hdr.bump = start;
                return;
            }

            // Otherwise link new FreeNode.
            unsafe {
                *(start as *mut FreeNode) = FreeNode { size, next };
            }
            if prev == 0 {
                hdr.free_head = start;
            } else {
                unsafe {
                    (*(prev as *mut FreeNode)).next = start;
                }
            }
        }
    }

    #[global_allocator]
    static ALLOCATOR: FreeListAllocator = FreeListAllocator;
}

#[cfg(target_os = "solana")]
pub use sbf_alloc::stats;
