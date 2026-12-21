//! A lightweight global allocator wrapper for tracking heap high-water marks.
//!
//! Unlike a full heap profiler, this does not retain per-allocation or
//! call-site information. It only tracks the total live bytes and the peak
//! live bytes since the last [`reset`].

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A `GlobalAlloc` wrapper around [`System`] that tracks live heap bytes.
pub struct TrackingAlloc;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static BASELINE: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_alloc(size: usize) {
    if size == 0 {
        return;
    }
    let current = CURRENT.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(current, Ordering::Relaxed);
}

#[inline]
fn record_dealloc(size: usize) {
    if size == 0 {
        return;
    }
    CURRENT.fetch_sub(size, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for TrackingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            match new_size.cmp(&layout.size()) {
                std::cmp::Ordering::Greater => {
                    record_alloc(new_size - layout.size());
                }
                std::cmp::Ordering::Less => {
                    record_dealloc(layout.size() - new_size);
                }
                std::cmp::Ordering::Equal => {}
            }
        }
        new_ptr
    }
}

/// Starts a new measurement window at the current live heap size.
///
/// [`max_bytes`] reports the peak increase over the live heap size observed
/// here. Frees of allocations made before this call reduce the live heap size
/// and are accounted for normally.
pub fn reset() {
    let baseline = CURRENT.load(Ordering::SeqCst);
    BASELINE.store(baseline, Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
}

/// Returns the peak live-heap increase in bytes since the last [`reset`].
pub fn max_bytes() -> usize {
    PEAK.load(Ordering::Relaxed)
        .saturating_sub(BASELINE.load(Ordering::Relaxed))
}

/// Returns the current live heap size in bytes.
pub fn current_bytes() -> usize {
    CURRENT.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_live_bytes_and_peak() {
        let alloc = TrackingAlloc;
        unsafe {
            reset();
            let start = current_bytes();

            let a = alloc.alloc(Layout::from_size_align(100, 8).unwrap());
            assert!(!a.is_null());
            assert_eq!(current_bytes(), start + 100);
            assert_eq!(max_bytes(), 100);

            let b = alloc.alloc(Layout::from_size_align(200, 8).unwrap());
            assert!(!b.is_null());
            assert_eq!(max_bytes(), 300);

            // Shrinking below the peak must not lower the peak.
            alloc.dealloc(a, Layout::from_size_align(100, 8).unwrap());
            assert_eq!(current_bytes(), start + 200);
            assert_eq!(max_bytes(), 300);

            let b = alloc.realloc(b, Layout::from_size_align(200, 8).unwrap(), 50);
            assert!(!b.is_null());
            assert_eq!(current_bytes(), start + 50);
            assert_eq!(max_bytes(), 300);

            alloc.dealloc(b, Layout::from_size_align(50, 8).unwrap());
            assert_eq!(current_bytes(), start);
            assert_eq!(max_bytes(), 300);
        }
    }
}
