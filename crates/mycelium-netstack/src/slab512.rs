// SPDX-License-Identifier: AGPL-3.0-or-later
//! Static 512-frame, 1,280-byte virtual IPv6 slab pool (`640 KiB` total)
//! backed by [`VerifiedSeptalNetstackMachine`].

use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use mycelium_crypto::PeerId;

use crate::error::NetstackError;
use crate::verified_netstack::{TURGOR_BAO_FAILURE, VerifiedSeptalNetstackMachine};

pub use crate::verified_netstack::{MAX_PEER_SLAB_FRAMES, NETSTACK_MTU, NETSTACK_SLAB_CAPACITY};

const BITMAP_WORDS: usize = NETSTACK_SLAB_CAPACITY / 64;

#[repr(C, align(64))]
#[derive(Clone)]
struct AlignedSlab1280 {
    bytes: [u8; NETSTACK_MTU],
    len: usize,
}

impl AlignedSlab1280 {
    fn new() -> Self {
        Self {
            bytes: [0u8; NETSTACK_MTU],
            len: 0,
        }
    }
}

#[derive(Default)]
struct PeerSlabTracker {
    machine: VerifiedSeptalNetstackMachine,
    pinned_rx: VecDeque<PooledNetstackFrame>,
}

struct NetstackSlabPoolInner {
    free_bitmap: [AtomicU64; BITMAP_WORDS],
    slots: Box<[Mutex<Option<Box<AlignedSlab1280>>>]>,
    peers: Mutex<BTreeMap<PeerId, PeerSlabTracker>>,
    pub frame_pool_drops: AtomicU64,
}

/// Static 512-frame (`640 KiB`) `1,280 B` packet slab pool with per-peer `64`-frame
/// quota enforced through [`VerifiedSeptalNetstackMachine`].
#[derive(Clone)]
pub struct NetstackSlabPool {
    inner: Arc<NetstackSlabPoolInner>,
}

impl fmt::Debug for NetstackSlabPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetstackSlabPool")
            .field("capacity", &NETSTACK_SLAB_CAPACITY)
            .field("available", &self.available_frames())
            .field("frame_pool_drops", &self.frame_pool_drops())
            .finish()
    }
}

impl Default for NetstackSlabPool {
    fn default() -> Self {
        Self::new()
    }
}

impl NetstackSlabPool {
    /// Pre-allocate the static `512`-frame (`640 KiB`) pool with zero runtime allocations.
    #[must_use]
    pub fn new() -> Self {
        let free_bitmap = core::array::from_fn(|_| AtomicU64::new(u64::MAX));
        let slots = (0..NETSTACK_SLAB_CAPACITY)
            .map(|_| Mutex::new(Some(Box::new(AlignedSlab1280::new()))))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            inner: Arc::new(NetstackSlabPoolInner {
                free_bitmap,
                slots,
                peers: Mutex::new(BTreeMap::new()),
                frame_pool_drops: AtomicU64::new(0),
            }),
        }
    }

    /// Global static slab capacity (`512`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        NETSTACK_SLAB_CAPACITY
    }

    /// Number of currently free frames in the global `512`-frame pool.
    #[must_use]
    pub fn available_frames(&self) -> usize {
        self.inner
            .free_bitmap
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones() as usize)
            .sum()
    }

    /// Number of frames currently leased out (`512 - available_frames()`).
    #[must_use]
    pub fn in_use_frames(&self) -> usize {
        NETSTACK_SLAB_CAPACITY.saturating_sub(self.available_frames())
    }

    /// Total frames dropped due to pool exhaustion or per-peer 64-frame quota saturation.
    #[must_use]
    pub fn frame_pool_drops(&self) -> u64 {
        self.inner.frame_pool_drops.load(Ordering::Relaxed)
    }

    /// Reference to the atomic `frame_pool_drops` counter.
    #[must_use]
    pub fn frame_pool_drops_atomic(&self) -> &AtomicU64 {
        &self.inner.frame_pool_drops
    }

    /// Number of frames currently reserved by `peer_id` (`<= 64`).
    #[must_use]
    pub fn peer_frame_count(&self, peer_id: &PeerId) -> usize {
        let guard = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(peer_id).map_or(0, |t| t.machine.peer_frames())
    }

    /// Sum of all per-peer held frame counts (for conservation audits).
    #[must_use]
    pub fn total_peer_held_frames(&self) -> usize {
        let guard = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(|t| t.machine.peer_frames()).sum()
    }

    fn acquire_raw_slot(&self) -> Option<(usize, Box<AlignedSlab1280>)> {
        for word_idx in 0..BITMAP_WORDS {
            let atom = &self.inner.free_bitmap[word_idx];
            let mut cur = atom.load(Ordering::Acquire);
            while cur != 0 {
                let bit = cur.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                match atom.compare_exchange_weak(
                    cur,
                    cur & !mask,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        let slot_idx = word_idx * 64 + bit;
                        let mut slot_guard = self.inner.slots[slot_idx]
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(mut buf) = slot_guard.take() {
                            buf.len = 0;
                            return Some((slot_idx, buf));
                        }
                        atom.fetch_or(mask, Ordering::Release);
                        break;
                    }
                    Err(observed) => cur = observed,
                }
            }
        }
        None
    }

    fn release_raw_slot(&self, slot_idx: usize, mut buf: Box<AlignedSlab1280>, owner: Option<PeerId>) {
        buf.len = 0;
        buf.bytes.fill(0);
        {
            let mut slot_guard = self.inner.slots[slot_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot_guard = Some(buf);
        }
        if let Some(peer_id) = owner {
            let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tracker) = peers.get_mut(&peer_id) {
                let _ = tracker.machine.release_slab_frame();
                if tracker.machine.peer_frames() == 0 && tracker.pinned_rx.is_empty() {
                    peers.remove(&peer_id);
                }
            }
        }
        let word_idx = slot_idx / 64;
        let bit = slot_idx % 64;
        self.inner.free_bitmap[word_idx].fetch_or(1u64 << bit, Ordering::Release);
    }

    /// Acquire a `1,280 B` frame attributed to `peer_id`, enforcing the `64`-frame per-peer quota.
    pub fn try_acquire_for_peer(&self, peer_id: PeerId) -> Result<PooledNetstackFrame, NetstackError> {
        {
            let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            let entry = peers.entry(peer_id).or_default();
            if !entry.machine.allocate_slab_frame() {
                let held = entry.machine.peer_frames();
                self.inner.frame_pool_drops.fetch_add(1, Ordering::Relaxed);
                return Err(NetstackError::PeerSlabQuotaExceeded {
                    peer_id,
                    held,
                    cap: MAX_PEER_SLAB_FRAMES,
                });
            }
        }
        if let Some((slot_idx, buf)) = self.acquire_raw_slot() {
            Ok(PooledNetstackFrame {
                pool: self.clone(),
                slot_idx,
                owner: Some(peer_id),
                buf: Some(buf),
            })
        } else {
            let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = peers.get_mut(&peer_id) {
                let _ = entry.machine.release_slab_frame();
                if entry.machine.peer_frames() == 0 && entry.pinned_rx.is_empty() {
                    peers.remove(&peer_id);
                }
            }
            self.inner.frame_pool_drops.fetch_add(1, Ordering::Relaxed);
            Err(NetstackError::SlabPoolExhausted)
        }
    }

    /// Acquire an unattributed `1,280 B` frame (for local TX egress).
    pub fn try_acquire_tx(&self) -> Result<PooledNetstackFrame, NetstackError> {
        if let Some((slot_idx, buf)) = self.acquire_raw_slot() {
            Ok(PooledNetstackFrame {
                pool: self.clone(),
                slot_idx,
                owner: None,
                buf: Some(buf),
            })
        } else {
            self.inner.frame_pool_drops.fetch_add(1, Ordering::Relaxed);
            Err(NetstackError::SlabPoolExhausted)
        }
    }

    /// Pin an already-acquired peer frame into the peer's tracked RX/reassembly queue.
    pub fn pin_frame_for_peer(&self, peer_id: PeerId, frame: PooledNetstackFrame) {
        let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
        peers.entry(peer_id).or_default().pinned_rx.push_back(frame);
    }

    /// Pop the oldest pinned frame for `peer_id` for normal consumption.
    #[must_use]
    pub fn pop_pinned_frame_for_peer(&self, peer_id: &PeerId) -> Option<PooledNetstackFrame> {
        let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
        let tracker = peers.get_mut(peer_id)?;
        tracker.pinned_rx.pop_front()
    }

    /// Reclaim 100% of pinned frames held for an occluded peer and return them to the 512-frame pool.
    pub fn reclaim_all_for_peer(&self, peer_id: &PeerId) -> usize {
        let drained: Vec<PooledNetstackFrame> = {
            let mut peers = self.inner.peers.lock().unwrap_or_else(|e| e.into_inner());
            let Some(tracker) = peers.get_mut(peer_id) else {
                return 0;
            };
            tracker.pinned_rx.drain(..).collect()
        };
        let count = drained.len();
        drop(drained);
        count
    }
}

/// RAII handle to a pre-allocated `1,280 B` frame buffer from [`NetstackSlabPool`].
pub struct PooledNetstackFrame {
    pool: NetstackSlabPool,
    slot_idx: usize,
    owner: Option<PeerId>,
    buf: Option<Box<AlignedSlab1280>>,
}

impl fmt::Debug for PooledNetstackFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledNetstackFrame")
            .field("slot_idx", &self.slot_idx)
            .field("owner", &self.owner)
            .field("len", &self.len())
            .finish()
    }
}

impl PooledNetstackFrame {
    /// Slot index in `0..512`.
    #[must_use]
    pub const fn slot_idx(&self) -> usize {
        self.slot_idx
    }

    /// Optional owning peer identity.
    #[must_use]
    pub const fn owner(&self) -> Option<PeerId> {
        self.owner
    }

    /// Valid payload length in bytes (`<= 1,280`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.as_ref().map_or(0, |b| b.len)
    }

    /// Returns `true` if `len() == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Set valid payload length (`<= 1,280`), returning an error if oversized.
    pub fn set_len(&mut self, len: usize) -> Result<(), NetstackError> {
        if len > NETSTACK_MTU {
            return Err(NetstackError::MalformedIpv6Packet {
                len,
                mtu: NETSTACK_MTU,
            });
        }
        if let Some(ref mut b) = self.buf {
            b.len = len;
        }
        Ok(())
    }

    /// Copy `payload` (`<= 1,280 B`) into this pre-allocated frame.
    pub fn copy_from_slice(&mut self, payload: &[u8]) -> Result<(), NetstackError> {
        if payload.len() > NETSTACK_MTU {
            return Err(NetstackError::MalformedIpv6Packet {
                len: payload.len(),
                mtu: NETSTACK_MTU,
            });
        }
        if let Some(ref mut b) = self.buf {
            b.bytes[..payload.len()].copy_from_slice(payload);
            b.len = payload.len();
        }
        Ok(())
    }

    /// Immutable slice of the valid payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        match self.buf {
            Some(ref b) => &b.bytes[..b.len],
            None => &[],
        }
    }

    /// Mutable access to the full `1,280 B` backing slab buffer.
    pub fn raw_mut(&mut self) -> &mut [u8; NETSTACK_MTU] {
        &mut self
            .buf
            .as_mut()
            .expect("PooledNetstackFrame buffer present until Drop")
            .bytes
    }
}

impl Deref for PooledNetstackFrame {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.payload()
    }
}

impl DerefMut for PooledNetstackFrame {
    fn deref_mut(&mut self) -> &mut Self::Target {
        let len = self.len();
        let b = self
            .buf
            .as_mut()
            .expect("PooledNetstackFrame buffer present until Drop");
        &mut b.bytes[..len]
    }
}

impl Drop for PooledNetstackFrame {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.release_raw_slot(self.slot_idx, buf, self.owner);
        }
    }
}

/// Pure scalar conservation model of the 512-frame pool backed by [`VerifiedSeptalNetstackMachine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slab512Ledger<const N: usize> {
    pub free_frames: usize,
    pub peer_frames: [usize; N],
    pub peer_occluded: [bool; N],
    pub drops: u64,
}

impl<const N: usize> Slab512Ledger<N> {
    /// Construct a fresh 512-frame ledger with `N` peer slots.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            free_frames: NETSTACK_SLAB_CAPACITY,
            peer_frames: [0usize; N],
            peer_occluded: [false; N],
            drops: 0,
        }
    }

    /// Sum of allocated frames across all peers.
    #[must_use]
    pub fn sum_allocated(&self) -> usize {
        self.peer_frames.iter().copied().sum()
    }

    /// Attempt to allocate one frame for `peer_idx` via [`VerifiedSeptalNetstackMachine`].
    pub fn allocate_for_peer(&mut self, peer_idx: usize) -> bool {
        if peer_idx >= N || self.peer_occluded[peer_idx] {
            self.drops = self.drops.saturating_add(1);
            return false;
        }
        let Some(mut m) = VerifiedSeptalNetstackMachine::from_open_pool_view(
            self.peer_frames[peer_idx],
            self.free_frames,
        ) else {
            self.drops = self.drops.saturating_add(1);
            return false;
        };
        if !m.allocate_slab_frame() {
            self.drops = self.drops.saturating_add(1);
            return false;
        }
        self.free_frames = m.free_frames();
        self.peer_frames[peer_idx] = m.peer_frames();
        true
    }

    /// Release one frame held by `peer_idx` via [`VerifiedSeptalNetstackMachine`].
    pub fn release_for_peer(&mut self, peer_idx: usize) -> bool {
        if peer_idx >= N || self.free_frames == usize::MAX || self.peer_frames[peer_idx] == 0 {
            return false;
        }
        if let Some(mut m) = VerifiedSeptalNetstackMachine::from_open_pool_view(
            self.peer_frames[peer_idx],
            self.free_frames,
        ) {
            let ok = m.release_slab_frame();
            if ok {
                self.free_frames = m.free_frames();
                self.peer_frames[peer_idx] = m.peer_frames();
            }
            return ok;
        }
        self.peer_frames[peer_idx] -= 1;
        self.free_frames += 1;
        true
    }

    /// Occlude `peer_idx` and immediately reclaim 100% of its frames via [`VerifiedSeptalNetstackMachine`].
    pub fn occlude_and_reclaim(&mut self, peer_idx: usize) -> usize {
        if peer_idx >= N {
            return 0;
        }
        self.peer_occluded[peer_idx] = true;
        if let Some(mut m) = VerifiedSeptalNetstackMachine::from_open_pool_view(
            self.peer_frames[peer_idx],
            self.free_frames,
        ) {
            let reclaimed = m.trigger_permanent_plug(TURGOR_BAO_FAILURE);
            self.free_frames = m.free_frames();
            self.peer_frames[peer_idx] = m.peer_frames();
            return reclaimed;
        }
        let reclaimed = self.peer_frames[peer_idx];
        self.peer_frames[peer_idx] = 0;
        self.free_frames = self.free_frames.saturating_add(reclaimed);
        reclaimed
    }
}

impl<const N: usize> Default for Slab512Ledger<N> {
    fn default() -> Self {
        Self::new()
    }
}
