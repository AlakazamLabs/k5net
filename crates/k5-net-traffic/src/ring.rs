//! A fixed ring: a first-in first-out queue whose storage is allocated once.

pub(crate) struct Ring<T: Copy> {
    buf: Box<[T]>,
    head: usize,
    len: usize,
}

impl<T: Copy> Ring<T> {
    /// A ring of `cap` (at least 1) items, every slot filled with `fill`.
    pub(crate) fn new(cap: usize, fill: T) -> Ring<T> {
        Ring {
            buf: vec![fill; cap.max(1)].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len == self.buf.len()
    }

    pub(crate) fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Adds `x` at the back; false (and nothing changes) if full.
    pub(crate) fn push(&mut self, x: T) -> bool {
        if self.is_full() {
            return false;
        }
        let at = (self.head + self.len) % self.buf.len();
        self.buf[at] = x;
        self.len += 1;
        true
    }

    /// Takes the front.
    pub(crate) fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let x = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(x)
    }

    /// Inserts `x` so that it becomes the `k`th item from the front (`k` at most the
    /// length), moving the items from there back by one; false (and nothing changes) if
    /// full. At most `len` moves.
    pub(crate) fn insert(&mut self, k: usize, x: T) -> bool {
        if self.is_full() || k > self.len {
            return false;
        }
        let cap = self.buf.len();
        let mut i = self.len;
        while i > k {
            self.buf[(self.head + i) % cap] = self.buf[(self.head + i - 1) % cap];
            i -= 1;
        }
        self.buf[(self.head + k) % cap] = x;
        self.len += 1;
        true
    }

    /// The `k`th item from the front.
    pub(crate) fn get(&self, k: usize) -> Option<T> {
        (k < self.len).then(|| self.buf[(self.head + k) % self.buf.len()])
    }

    /// Changes every item in place, front to back.
    pub(crate) fn for_each_mut(&mut self, mut f: impl FnMut(&mut T)) {
        let cap = self.buf.len();
        for k in 0..self.len {
            f(&mut self.buf[(self.head + k) % cap]);
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        self.buf.len() * size_of::<T>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_in_first_out_and_bounded() {
        let mut r = Ring::new(3, 0u32);
        assert!(r.push(1) && r.push(2) && r.push(3));
        assert!(!r.push(4) && r.is_full());
        assert_eq!((r.get(0), r.get(2), r.get(3)), (Some(1), Some(3), None));
        assert_eq!(r.pop(), Some(1));
        assert!(r.push(4));
        assert_eq!(
            [r.pop(), r.pop(), r.pop(), r.pop()],
            [Some(2), Some(3), Some(4), None]
        );
        assert!(r.len() == 0 && r.capacity() == 3);
    }

    #[test]
    fn insert_keeps_the_rest_in_order_across_the_wrap() {
        let mut r = Ring::new(4, 0u32);
        assert!(r.push(1) && r.push(2) && r.push(3));
        assert_eq!(r.pop(), Some(1));
        assert!(r.push(4)); // 2, 3, 4, wrapped
        assert!(r.insert(1, 9));
        assert_eq!(
            (0..4).map(|k| r.get(k)).collect::<Vec<_>>(),
            [Some(2), Some(9), Some(3), Some(4)]
        );
        assert!(!r.insert(0, 7), "full");
        assert_eq!(r.pop(), Some(2));
        assert!(r.insert(3, 5), "at the back");
        assert!(!r.insert(9, 5) || r.len() == 4);
        assert_eq!(
            [r.pop(), r.pop(), r.pop(), r.pop()],
            [Some(9), Some(3), Some(4), Some(5)]
        );
    }
}
