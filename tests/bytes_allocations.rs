use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Buf as _;
use masque::connection::ServerBufFactory;
use quiche::BufFactory as _;

struct CountingAlloc;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Every method forwards the exact layout and pointer invariants to
// `std::alloc::System` while counting allocation calls atomically.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller upholds `GlobalAlloc::alloc` layout invariants.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` came from `System::alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller upholds `GlobalAlloc::alloc_zeroed` invariants.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` came from `System` and `new_size` is caller-valid.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn dgram_buf_advance_amortizes_allocations_with_rolling_slab() {
    let frame = [0x01_u8; 1_202];

    // Warm thread-local slab once before measuring exact allocation counts.
    black_box(ServerBufFactory::dgram_buf_from_slice(&frame));

    ALLOCATIONS.store(0, Ordering::SeqCst);
    for _ in 0..10_000 {
        let mut wire = ServerBufFactory::dgram_buf_from_slice(&frame);
        wire.advance(2);
        black_box(&wire[..]);
    }
    // 64 KiB holds 54 * 1,202 B frames (ceil(10_000 / 54) = 186 slab refills, each
    // performing 1 backing Vec allocation + 1 Shared promotion header = ~370 allocs).
    let advance_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert!(
        advance_allocs < 450,
        "rolling slab expected <450 allocations for 10,000 datagrams, got {advance_allocs}"
    );

    ALLOCATIONS.store(0, Ordering::SeqCst);
    for _ in 0..10_000 {
        let mut wire = ServerBufFactory::dgram_buf_from_slice(&frame);
        wire.advance(2);
        let sliced = wire.slice(..);
        black_box(&sliced[..]);
    }
    let slice_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert!(
        slice_allocs < 450,
        "rolling slab expected <450 allocations, got {slice_allocs}"
    );

    let jumbo = [0x02_u8; 5_000];
    ALLOCATIONS.store(0, Ordering::SeqCst);
    let wire = ServerBufFactory::dgram_buf_from_slice(&jumbo);
    black_box(&wire[..]);
    assert_eq!(ALLOCATIONS.load(Ordering::SeqCst), 1);
}
