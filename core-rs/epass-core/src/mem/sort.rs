//! Sorting in constant stack space.
//!
//! `core`'s `sort_unstable` is a quicksort that recurses up to 2 log2(n)
//! levels, each with a frame of several hundred bytes: too deep for a
//! kernel stack under a large program. Heapsort needs no recursion.

/// Sort `v` ascending (heapsort; equal elements are indistinguishable).
pub fn heap_sort<T: Ord>(v: &mut [T]) {
    heap_sort_by(v, |a, b| a < b);
}

/// Sort `v` by `key` (heapsort; not stable: use a unique key where the order
/// of equal keys matters).
pub fn heap_sort_by_key<T, K: Ord, F: FnMut(&T) -> K>(v: &mut [T], mut key: F) {
    heap_sort_by(v, |a, b| key(a) < key(b));
}

fn heap_sort_by<T, F: FnMut(&T, &T) -> bool>(v: &mut [T], mut less: F) {
    let n = v.len();
    let mut i = n / 2;
    while i > 0 {
        i -= 1;
        sift_down(v, i, n, &mut less);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        v.swap(0, end);
        sift_down(v, 0, end, &mut less);
    }
}

/// Restore the max-heap property below `root` in `v[..end]`.
fn sift_down<T, F: FnMut(&T, &T) -> bool>(v: &mut [T], mut root: usize, end: usize, less: &mut F) {
    loop {
        let mut child = 2 * root + 1;
        if child >= end {
            return;
        }
        if child + 1 < end && is_less(v, child, child + 1, less) {
            child += 1;
        }
        if !is_less(v, root, child, less) {
            return;
        }
        v.swap(root, child);
        root = child;
    }
}

fn is_less<T, F: FnMut(&T, &T) -> bool>(v: &[T], a: usize, b: usize, less: &mut F) -> bool {
    match (v.get(a), v.get(b)) {
        (Some(x), Some(y)) => less(x, y),
        _ => false,
    }
}
