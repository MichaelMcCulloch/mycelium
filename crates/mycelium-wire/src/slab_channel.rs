// SPDX-License-Identifier: AGPL-3.0-or-later
//! Static 1,500-byte aligned frame slab pool and constant-time bounded channels.

use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use zeroize::Zeroize;

use crate::error::WireError;
use crate::verified_wire;

/// Fixed packet slab buffer size in bytes (standard Ethernet / WAN MTU ceiling).
pub const FRAME_SLAB_BYTES: usize = verified_wire::FRAME_SLAB_BYTES;

/// Default number of pre-allocated 1,500-byte slabs in [`StaticFramePool`].
pub const DEFAULT_FRAME_POOL_CAPACITY: usize = 512;

/// Fixed capacity for cross-layer data plane channels (`capacity = 256`).
pub const DATA_CHANNEL_CAPACITY: usize = verified_wire::DATA_CHANNEL_CAPACITY;

/// Fixed capacity for cross-layer control plane channels (`capacity = 64`).
pub const CONTROL_CHANNEL_CAPACITY: usize = verified_wire::CONTROL_CHANNEL_CAPACITY;

#[repr(C, align(64))]
#[derive(Clone)]
struct AlignedFrame {
    bytes: [u8; FRAME_SLAB_BYTES],
    len: usize,
}

impl AlignedFrame {
    fn new() -> Self {
        Self {
            bytes: [0u8; FRAME_SLAB_BYTES],
            len: 0,
        }
    }
}

struct FramePoolInner {
    capacity: usize,
    words: usize,
    free_bitmap: Box<[AtomicU64]>,
    slots: Box<[Mutex<Option<Box<AlignedFrame>>>]>,
    shed_drops: AtomicU64,
}

/// Pre-allocated, fixed-capacity pool of aligned 1,500-byte frame buffers with
#[derive(Clone)]
pub struct StaticFramePool { inner: Arc<FramePoolInner>, }

impl fmt::Debug for StaticFramePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticFramePool").field("capacity", &self.capacity())
            .field("available", &self.available()).field("shed_drops", &self.shed_drops()).finish()
    }
}

impl Default for StaticFramePool {
    fn default() -> Self { Self::new(DEFAULT_FRAME_POOL_CAPACITY) }
}

impl StaticFramePool {
    /// Pre-allocate a pool with `capacity` aligned 1,500-byte frame buffers.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "StaticFramePool capacity must be non-zero");
        let words = if capacity <= 1_048_576 {
            verified_wire::slab_pool_word_count(capacity)
        } else {
            capacity.div_ceil(64)
        };
        let free_bitmap = (0..words)
            .map(|word_idx| {
                let remaining = capacity - word_idx * 64;
                let mask = if remaining >= 64 { u64::MAX } else { (1u64 << remaining) - 1 };
                AtomicU64::new(mask)
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let slots = (0..capacity)
            .map(|_| Mutex::new(Some(Box::new(AlignedFrame::new()))))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            inner: Arc::new(FramePoolInner {
                capacity,
                words,
                free_bitmap, slots,
                shed_drops: AtomicU64::new(0), }),
        }
    }
    /// Total pre-allocated frame capacity.
    #[must_use]
    pub fn capacity(&self) -> usize { self.inner.capacity }
    /// Approximate number of currently available free frames.
    #[must_use]
    pub fn available(&self) -> usize {
        self.inner.free_bitmap.iter().map(|w| w.load(Ordering::Relaxed).count_ones() as usize).sum()
    }
    /// Approximate number of currently leased frames.
    #[must_use]
    pub fn in_use(&self) -> usize { self.capacity().saturating_sub(self.available()) }
    /// Total number of acquisition attempts shed because the pool was empty.
    #[must_use]
    pub fn shed_drops(&self) -> u64 { self.inner.shed_drops.load(Ordering::Relaxed) }
    /// Acquire a pre-allocated 1,500-byte frame buffer in `O(1)` time without
    pub fn try_acquire(&self) -> Option<PooledFrame> {
        for word_idx in 0..self.inner.words {
            let atom = &self.inner.free_bitmap[word_idx];
            let mut cur = atom.load(Ordering::Acquire);
            while cur != 0 {
                let bit = cur.trailing_zeros() as usize;
                let slot_idx = word_idx * 64 + bit;
                if slot_idx >= self.inner.capacity { break; }
                let next = cur & !(1u64 << bit);
                match atom.compare_exchange_weak(cur, next, Ordering::Acquire, Ordering::Relaxed) {
                    Ok(_) => {
                        let frame = self.inner.slots[slot_idx]
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                            .expect("claimed slot must contain pre-allocated frame");
                        return Some(PooledFrame {
                            pool: Arc::clone(&self.inner), slot_idx, frame: Some(frame),
                        });
                    }
                    Err(observed) => cur = observed,
                }
            }
        }
        self.inner.shed_drops.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Exclusive handle to a pre-allocated 1,500-byte buffer leased from [`StaticFramePool`].
pub struct PooledFrame {
    pool: Arc<FramePoolInner>,
    slot_idx: usize,
    frame: Option<Box<AlignedFrame>>,
}

impl fmt::Debug for PooledFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledFrame").field("slot_idx", &self.slot_idx).field("len", &self.len()).finish()
    }
}

impl PooledFrame {
    /// Pool slot index for this buffer.
    #[must_use]
    pub fn slot_index(&self) -> usize { self.slot_idx }
    /// Valid payload byte count (`<= 1,500`).
    #[must_use]
    pub fn len(&self) -> usize { self.frame.as_ref().map_or(0, |f| f.len) }
    /// Returns `true` if `len() == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    /// Maximum buffer capacity (`1,500` bytes).
    #[must_use]
    pub const fn capacity(&self) -> usize { FRAME_SLAB_BYTES }
    /// Read-only view of the valid payload bytes `&buf[..len]`.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        let f = self.frame.as_ref().expect("frame present until drop");
        &f.bytes[..f.len]
    }
    /// Mutable view of the valid payload bytes `&mut buf[..len]`.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let f = self.frame.as_mut().expect("frame present until drop");
        let len = f.len;
        &mut f.bytes[..len]
    }
    /// Mutable view of the full 1,500-byte backing buffer.
    pub fn as_mut_full_buffer(&mut self) -> &mut [u8; FRAME_SLAB_BYTES] {
        let f = self.frame.as_mut().expect("frame present until drop");
        &mut f.bytes
    }
    /// Set the active payload length after writing directly into [`Self::as_mut_full_buffer`].
    pub fn set_len(&mut self, len: usize) -> Result<(), WireError> {
        if !verified_wire::slab_frame_len_valid(len) {
            return Err(WireError::FrameTooLarge { len, max: FRAME_SLAB_BYTES });
        }
        if let Some(f) = self.frame.as_mut() { f.len = len; }
        Ok(())
    }
    /// Copy `data` into the slab and update the valid length.
    pub fn write_from_slice(&mut self, data: &[u8]) -> Result<(), WireError> {
        if !verified_wire::slab_frame_len_valid(data.len()) {
            return Err(WireError::FrameTooLarge { len: data.len(), max: FRAME_SLAB_BYTES });
        }
        let f = self.frame.as_mut().expect("frame present until drop");
        f.bytes[..data.len()].copy_from_slice(data);
        f.len = data.len();
        Ok(())
    }
}

impl Deref for PooledFrame {
    type Target = [u8];
    fn deref(&self) -> &Self::Target { self.as_slice() }
}

impl DerefMut for PooledFrame {
    fn deref_mut(&mut self) -> &mut Self::Target { self.as_mut_slice() }
}

impl Drop for PooledFrame {
    fn drop(&mut self) {
        if let Some(mut frame) = self.frame.take() {
            let used = frame.len.min(FRAME_SLAB_BYTES);
            frame.bytes[..used].zeroize();
            frame.len = 0;
            let mut guard = self.pool.slots[self.slot_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(frame);
            drop(guard);
            let word_idx = self.slot_idx / 64;
            let bit = self.slot_idx % 64;
            self.pool.free_bitmap[word_idx].fetch_or(1u64 << bit, Ordering::Release);
        }
    }
}

/// Sender half of a bounded cross-layer channel with non-blocking `O(1)` shedding.
pub struct BoundedChannelSender<T, const CAP: usize> {
    tx: mpsc::Sender<T>,
    shed_drops: Arc<AtomicU64>,
}

impl<T, const CAP: usize> Clone for BoundedChannelSender<T, CAP> {
    fn clone(&self) -> Self { Self { tx: self.tx.clone(), shed_drops: Arc::clone(&self.shed_drops) }
    }
}

impl<T, const CAP: usize> fmt::Debug for BoundedChannelSender<T, CAP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedChannelSender").field("capacity", &CAP).field("shed_drops", &self.shed_drops()).finish()
    }
}

impl<T, const CAP: usize> BoundedChannelSender<T, CAP> {
    /// Fixed compile-time capacity of this channel.
    #[must_use]
    pub const fn capacity(&self) -> usize { CAP }
    /// Number of messages shed because the bounded queue was full.
    #[must_use]
    pub fn shed_drops(&self) -> u64 { self.shed_drops.load(Ordering::Relaxed) }
    /// Attempt to enqueue `item` without blocking; if full, immediately sheds
    pub fn try_send_or_shed(&self, item: T) -> Result<(), WireError> {
        match self.tx.try_send(item) {
            Ok(()) => {
                debug_assert_eq!(verified_wire::slab_channel_shed_delta(false), 0);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let delta = verified_wire::slab_channel_shed_delta(true);
                self.shed_drops.fetch_add(delta, Ordering::Relaxed);
                Err(WireError::ChannelFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(WireError::ChannelClosed),
        }
    }
    /// Async backpressure send waiting until queue capacity becomes available.
    pub async fn send(&self, item: T) -> Result<(), WireError> {
        self.tx.send(item).await.map_err(|_| WireError::ChannelClosed)
    }
}

/// Receiver half of a bounded cross-layer channel.
pub struct BoundedChannelReceiver<T, const CAP: usize> {
    rx: mpsc::Receiver<T>,
    shed_drops: Arc<AtomicU64>,
}

impl<T, const CAP: usize> fmt::Debug for BoundedChannelReceiver<T, CAP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedChannelReceiver").field("capacity", &CAP).field("shed_drops", &self.shed_drops())
            .finish()
    }
}

impl<T, const CAP: usize> BoundedChannelReceiver<T, CAP> {
    /// Fixed compile-time capacity of this channel.
    #[must_use]
    pub const fn capacity(&self) -> usize { CAP }
    /// Number of messages shed by senders due to full queue.
    #[must_use]
    pub fn shed_drops(&self) -> u64 { self.shed_drops.load(Ordering::Relaxed) }
    /// Receive the next item asynchronously.
    pub async fn recv(&mut self) -> Option<T> { self.rx.recv().await }
    /// Non-blocking receive attempt.
    pub fn try_recv(&mut self) -> Result<T, mpsc::error::TryRecvError> { self.rx.try_recv() }
}

/// Fixed-capacity (`256`) data-plane channel wrapping `tokio::sync::mpsc`.
pub struct BoundedDataChannel<T> {
    tx: BoundedChannelSender<T, DATA_CHANNEL_CAPACITY>,
    rx: BoundedChannelReceiver<T, DATA_CHANNEL_CAPACITY>,
}

impl<T> Default for BoundedDataChannel<T> { fn default() -> Self { Self::new() }
}

impl<T> BoundedDataChannel<T> {
    /// Create a new bounded data channel with capacity `256`.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(DATA_CHANNEL_CAPACITY);
        let shed_drops = Arc::new(AtomicU64::new(0));
        Self { tx: BoundedChannelSender { tx, shed_drops: Arc::clone(&shed_drops) },
            rx: BoundedChannelReceiver { rx, shed_drops },
        }
    }
    /// Return a cloneable sender handle.
    #[must_use]
    pub fn sender(&self) -> BoundedChannelSender<T, DATA_CHANNEL_CAPACITY> { self.tx.clone() }
    /// Split into `(sender, receiver)` halves.
    #[must_use]
    pub fn split(self) -> (BoundedChannelSender<T, DATA_CHANNEL_CAPACITY>,
        BoundedChannelReceiver<T, DATA_CHANNEL_CAPACITY>) { (self.tx, self.rx) }
    /// Attempt non-blocking send, shedding on full queue.
    pub fn try_send_or_shed(&self, item: T) -> Result<(), WireError> { self.tx.try_send_or_shed(item) }
    /// Receive next queued data item.
    pub async fn recv(&mut self) -> Option<T> { self.rx.recv().await }
    /// Total shed drops observed on this channel.
    #[must_use]
    pub fn shed_drops(&self) -> u64 { self.tx.shed_drops() }
}

/// Fixed-capacity (`64`) control-plane channel wrapping `tokio::sync::mpsc`.
pub struct BoundedControlChannel<T> {
    tx: BoundedChannelSender<T, CONTROL_CHANNEL_CAPACITY>,
    rx: BoundedChannelReceiver<T, CONTROL_CHANNEL_CAPACITY>,
}

impl<T> Default for BoundedControlChannel<T> { fn default() -> Self { Self::new() }
}

impl<T> BoundedControlChannel<T> {
    /// Create a new bounded control channel with capacity `64`.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
        let shed_drops = Arc::new(AtomicU64::new(0));
        Self { tx: BoundedChannelSender { tx, shed_drops: Arc::clone(&shed_drops) },
            rx: BoundedChannelReceiver { rx, shed_drops },
        }
    }
    /// Return a cloneable sender handle.
    #[must_use]
    pub fn sender(&self) -> BoundedChannelSender<T, CONTROL_CHANNEL_CAPACITY> { self.tx.clone() }
    /// Split into `(sender, receiver)` halves.
    #[must_use]
    pub fn split(self) -> (BoundedChannelSender<T, CONTROL_CHANNEL_CAPACITY>,
        BoundedChannelReceiver<T, CONTROL_CHANNEL_CAPACITY>) { (self.tx, self.rx) }
    /// Attempt non-blocking send, shedding on full queue.
    pub fn try_send_or_shed(&self, item: T) -> Result<(), WireError> { self.tx.try_send_or_shed(item) }
    /// Receive next queued control item.
    pub async fn recv(&mut self) -> Option<T> { self.rx.recv().await }
    /// Total shed drops observed on this channel.
    #[must_use]
    pub fn shed_drops(&self) -> u64 { self.tx.shed_drops() }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_static_frame_pool_bounded_shed() {
        let pool = StaticFramePool::new(2);
        let f0 = pool.try_acquire().unwrap();
        let f1 = pool.try_acquire().unwrap();
        assert_eq!(pool.available(), 0);
        assert!(pool.try_acquire().is_none());
        assert_eq!(pool.shed_drops(), 1);
        drop(f0);
        assert_eq!(pool.available(), 1);
        drop(f1);
        assert_eq!(pool.available(), 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_channels_enforce_exact_capacities_and_shed() {
        let mut data_ch = BoundedDataChannel::<usize>::new();
        for i in 0..DATA_CHANNEL_CAPACITY {
            data_ch.try_send_or_shed(i).unwrap();
        }
        assert!(matches!(data_ch.try_send_or_shed(999), Err(WireError::ChannelFull)));
        assert_eq!(data_ch.shed_drops(), 1);
        assert_eq!(data_ch.recv().await, Some(0));
        let mut ctrl_ch = BoundedControlChannel::<usize>::new();
        for i in 0..CONTROL_CHANNEL_CAPACITY {
            ctrl_ch.try_send_or_shed(i).unwrap();
        }
        assert!(matches!(ctrl_ch.try_send_or_shed(999), Err(WireError::ChannelFull)));
        assert_eq!(ctrl_ch.shed_drops(), 1);
        assert_eq!(ctrl_ch.recv().await, Some(0));
    }
}
