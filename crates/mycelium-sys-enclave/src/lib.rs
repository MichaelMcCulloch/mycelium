// SPDX-License-Identifier: AGPL-3.0-or-later
//! Audited OS enclave memory wrapper for Mycelium.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]
#![allow(unexpected_cfgs)]

pub mod verified_enclave;

use core::fmt;
use zeroize::Zeroize;

/// Maximum allocation size permitted for a single [`LockedBuffer`] (16 MiB).
pub use verified_enclave::MAX_ENCLAVE_BYTES;
pub use verified_enclave::{
    ENCLAVE_PHASE_ALLOCATED, ENCLAVE_PHASE_SECRET_LOADED, ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP,
    VerifiedEnclaveLeaseMachine, ZeroizedDropPermit,
};

/// Errors returned by [`LockedBuffer`] and process hardening operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnclaveError {
    /// Requested buffer length was zero.
    #[error("enclave buffer length must be non-zero")]
    ZeroLength,
    /// Requested buffer length exceeded [`MAX_ENCLAVE_BYTES`].
    #[error("enclave buffer length {requested} exceeds maximum {max}", max = MAX_ENCLAVE_BYTES)]
    ExceedsMaxBytes {
        /// Requested capacity in bytes.
        requested: usize,
    },
    /// OS memory locking failed when strict locking was requested.
    #[error("strict mlock failed with OS error code {os_error}")]
    StrictMlockFailed {
        /// Platform `errno` / GetLastError code.
        os_error: i32,
    },
    /// Process dumpability / anti-debug hardening failed.
    #[error("process hardening failed with OS error code {os_error}")]
    ProcessHardeningFailed {
        /// Platform `errno` / GetLastError code.
        os_error: i32,
    },
}

/// Zeroized, OS-memory-locked enclave buffer for secret material.
pub struct LockedBuffer {
    buf: Box<[u8]>,
    lease: VerifiedEnclaveLeaseMachine,
}

impl LockedBuffer {
    /// Allocates a zeroed [`LockedBuffer`] of `len` bytes and applies best-effort
    /// OS memory locking and core-dump exclusion.
    pub fn new(len: usize) -> Result<Self, EnclaveError> {
        match VerifiedEnclaveLeaseMachine::check_capacity_code(len) {
            verified_enclave::ENCLAVE_CAP_OK => {}
            verified_enclave::ENCLAVE_CAP_ZERO_LENGTH => return Err(EnclaveError::ZeroLength),
            _ => return Err(EnclaveError::ExceedsMaxBytes { requested: len }),
        }
        let _ = harden_process_dumpable();
        let buf = vec![0u8; len].into_boxed_slice();
        let (is_mlocked, is_dontdump) = os::try_lock_and_dontdump(buf.as_ptr(), buf.len());
        let Some(lease) =
            VerifiedEnclaveLeaseMachine::try_allocate(buf.len(), false, is_mlocked, is_dontdump)
        else {
            return Err(EnclaveError::ExceedsMaxBytes { requested: len });
        };
        debug_assert_eq!(lease.potential(), 0);
        Ok(Self { buf, lease })
    }
    /// Allocates a [`LockedBuffer`] of `len` bytes and enforces strict OS memory locking.
    pub fn new_strict(len: usize) -> Result<Self, EnclaveError> {
        let mut buffer = Self::new(len)?;
        buffer.lock_strict()?;
        Ok(buffer)
    }
    /// Allocates a [`LockedBuffer`] initialized from `secret`, then zeroizes `secret`.
    pub fn from_slice_zeroizing(secret: &mut [u8]) -> Result<Self, EnclaveError> {
        let src_len = secret.len();
        let mut buffer = Self::new(src_len)?;
        buffer.as_mut_slice().copy_from_slice(secret);
        secret.zeroize();
        let src_zeroized = secret.iter().all(|&b| b == 0);
        if !buffer
            .lease
            .confirm_secret_loaded_from_zeroized_source(src_len, src_zeroized)
        {
            return Err(EnclaveError::ZeroLength);
        }
        Ok(buffer)
    }
    /// Requires that the backing memory is locked into RAM (`mlock` / `VirtualLock`).
    pub fn lock_strict(&mut self) -> Result<(), EnclaveError> {
        if self.lease.upgrade_strict_mlock(false) {
            return Ok(());
        }
        os::lock_strict(self.buf.as_ptr(), self.buf.len())?;
        if !self.lease.upgrade_strict_mlock(true) {
            return Err(EnclaveError::StrictMlockFailed { os_error: -1 });
        }
        Ok(())
    }
    /// Returns the buffer length in bytes (always in `1..=MAX_ENCLAVE_BYTES`).
    #[inline]
    pub fn len(&self) -> usize {
        debug_assert_eq!(self.buf.len(), self.lease.capacity_bytes());
        self.lease.capacity_bytes()
    }
    /// Always returns `false` because [`LockedBuffer`] forbids zero-length allocations.
    #[inline]
    pub fn is_empty(&self) -> bool { self.buf.is_empty() }
    /// Returns `true` if the backing memory is currently locked via OS `mlock` / `VirtualLock`.
    #[inline]
    pub fn is_mlocked(&self) -> bool { self.lease.is_mlocked() }
    /// Returns `true` if `MADV_DONTDUMP` succeeded on the backing pages.
    #[inline]
    pub fn is_dontdump(&self) -> bool { self.lease.is_dontdump() }
    /// Returns the current formally verified lifecycle phase (`ENCLAVE_PHASE_*`).
    #[inline]
    pub fn lifecycle_phase(&self) -> u8 { self.lease.phase() }
    /// Returns `true` if the enclave lease currently records verified all-zero state.
    #[inline]
    pub fn is_zeroized(&self) -> bool { self.lease.is_zeroized() }
    /// Borrows the secret buffer as an immutable byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] { &self.buf }
    /// Borrows the secret buffer as a mutable byte slice, advancing `Allocated -> SecretLoaded`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let _ = self.lease.mark_secret_loaded();
        &mut self.buf
    }
}

impl AsRef<[u8]> for LockedBuffer {
    #[inline]
    fn as_ref(&self) -> &[u8] { &self.buf }
}

impl AsMut<[u8]> for LockedBuffer {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] { self.as_mut_slice() }
}

impl Zeroize for LockedBuffer {
    fn zeroize(&mut self) {
        self.buf.zeroize();
        let _ = self.lease.record_in_place_zeroize();
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
        if let Some(permit) = self.lease.finalize_zeroized_for_drop(true) {
            os::unlock_memory(self.buf.as_ptr(), self.buf.len(), permit);
        }
    }
}

impl fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBuffer")
            .field("len", &self.lease.capacity_bytes())
            .field("phase", &self.lease.phase())
            .field("is_mlocked", &self.lease.is_mlocked())
            .field("is_dontdump", &self.lease.is_dontdump())
            .finish()
    }
}

/// Hardens the current process against core dumps and debugger attachment.
pub fn harden_process_dumpable() -> Result<(), EnclaveError> { os::harden_process_dumpable() }

/// Opens a non-blocking, close-on-exec Linux `AF_NETLINK` (`NETLINK_ROUTE`) socket subscribed
/// to link, IPv4/IPv6 address, and IPv4/IPv6 route change multicast groups for 0-wakeup
/// event-driven interface monitoring.
#[cfg(target_os = "linux")]
pub fn open_netlink_route_change_fd() -> Result<std::os::fd::OwnedFd, std::io::Error> {
    use std::os::fd::FromRawFd;

    // SAFETY: `libc::socket` with valid Linux netlink constants takes no pointers and returns an fd or -1.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `sockaddr_nl` is a POD C struct valid when zero-initialized.
    let mut addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_pid = 0;
    addr.nl_groups = (libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE) as u32;

    // SAFETY: `fd` is a valid open socket descriptor and `addr` points to a properly sized `sockaddr_nl`.
    let bind_rc = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` was opened above and is not yet wrapped in `OwnedFd`.
        let _ = unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: `fd >= 0` is a freshly created and bound file descriptor uniquely owned here.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Drains all currently queued bytes from a non-blocking file descriptor using a fixed
/// 4,096-byte stack buffer until `EAGAIN` / `EWOULDBLOCK` or `<= 0`, returning total bytes drained.
#[cfg(target_os = "linux")]
pub fn drain_nonblocking_fd(fd: std::os::fd::BorrowedFd<'_>) -> usize {
    use std::os::fd::AsRawFd;

    let raw_fd = fd.as_raw_fd();
    let mut buf = [0u8; 4096];
    let mut drained = 0usize;
    loop {
        // SAFETY: `raw_fd` is borrowed for the duration of this call and `buf` is a valid 4096-byte stack buffer.
        let rc = unsafe { libc::read(raw_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if rc > 0 {
            drained = drained.saturating_add(rc as usize);
        } else if rc < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            break;
        } else {
            break;
        }
    }
    drained
}

mod os {
    use super::{EnclaveError, ZeroizedDropPermit};
    #[cfg(all(unix, not(kani)))]
    pub(super) fn try_lock_and_dontdump(ptr: *const u8, len: usize) -> (bool, bool) {
        // SAFETY: `ptr` points to a valid live allocation of `len` bytes owned by `LockedBuffer`.
        let mlock_rc = unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) };
        let is_mlocked = mlock_rc == 0;
        #[cfg(target_os = "linux")]
        let is_dontdump = {
            // SAFETY: `ptr` and `len` refer to live memory; Linux returns EINVAL harmlessly if unaligned.
            let madvise_rc = unsafe { libc::madvise(ptr.cast_mut().cast::<libc::c_void>(), len, libc::MADV_DONTDUMP) };
            madvise_rc == 0
        };
        #[cfg(not(target_os = "linux"))]
        let is_dontdump = false;
        (is_mlocked, is_dontdump)
    }
    #[cfg(all(unix, not(kani)))]
    pub(super) fn lock_strict(ptr: *const u8, len: usize) -> Result<(), EnclaveError> {
        // SAFETY: `ptr` points to a valid live allocation of `len` bytes owned by `LockedBuffer`.
        let rc = unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) };
        if rc == 0 {
            Ok(())
        } else {
            let os_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            Err(EnclaveError::StrictMlockFailed { os_error })
        }
    }
    #[cfg(all(unix, not(kani)))]
    pub(super) fn unlock_memory(ptr: *const u8, len: usize, permit: ZeroizedDropPermit) {
        if permit.consume_for_munlock() {
            // SAFETY: Caller (`LockedBuffer::drop`) zeroized `ptr..ptr+len` and consumed the linear permit.
            let _ = unsafe { libc::munlock(ptr.cast::<libc::c_void>(), len) };
        }
    }
    #[cfg(all(target_os = "linux", not(kani)))]
    pub(super) fn harden_process_dumpable() -> Result<(), EnclaveError> {
        // SAFETY: `PR_SET_DUMPABLE` with arg2 = 0 takes no pointers and disables core dumps.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            let os_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            Err(EnclaveError::ProcessHardeningFailed { os_error })
        }
    }
    #[cfg(all(target_os = "macos", not(kani)))]
    pub(super) fn harden_process_dumpable() -> Result<(), EnclaveError> {
        #[cfg(not(test))]
        {
            // SAFETY: `PT_DENY_ATTACH` with null addr disables ptrace attachment on macOS.
            let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, core::ptr::null_mut(), 0) };
            if rc != 0 {
                let os_error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                return Err(EnclaveError::ProcessHardeningFailed { os_error });
            }
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos"), not(kani)))]
    pub(super) fn harden_process_dumpable() -> Result<(), EnclaveError> { Ok(()) }
    #[cfg(all(windows, not(kani)))]
    mod win_ffi {
        use core::ffi::c_void;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            pub(super) fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
            pub(super) fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
            pub(super) fn GetLastError() -> u32;
        }
    }
    #[cfg(all(windows, not(kani)))]
    pub(super) fn try_lock_and_dontdump(ptr: *const u8, len: usize) -> (bool, bool) {
        // SAFETY: `ptr` points to a valid live allocation of `len` bytes.
        let ok = unsafe { win_ffi::VirtualLock(ptr.cast_mut().cast(), len) } != 0;
        (ok, false)
    }
    #[cfg(all(windows, not(kani)))]
    pub(super) fn lock_strict(ptr: *const u8, len: usize) -> Result<(), EnclaveError> {
        // SAFETY: `ptr` points to a valid live allocation of `len` bytes.
        let ok = unsafe { win_ffi::VirtualLock(ptr.cast_mut().cast(), len) } != 0;
        if ok {
            Ok(())
        } else {
            // SAFETY: `GetLastError` reads thread-local Windows error status.
            let code = unsafe { win_ffi::GetLastError() } as i32;
            Err(EnclaveError::StrictMlockFailed { os_error: code })
        }
    }
    #[cfg(all(windows, not(kani)))]
    pub(super) fn unlock_memory(ptr: *const u8, len: usize, permit: ZeroizedDropPermit) {
        if permit.consume_for_munlock() {
            // SAFETY: `ptr`..`ptr+len` is valid, live, already zeroized, and locked.
            let _ = unsafe { win_ffi::VirtualUnlock(ptr.cast_mut().cast(), len) };
        }
    }
    #[cfg(all(windows, not(kani)))] pub(super) fn harden_process_dumpable() -> Result<(), EnclaveError> { Ok(())
    }
    #[cfg(any(kani, all(not(unix), not(windows))))]
    pub(super) fn try_lock_and_dontdump(_ptr: *const u8, _len: usize) -> (bool, bool) { (false, false) }
    #[cfg(any(kani, all(not(unix), not(windows))))]
    pub(super) fn lock_strict(_ptr: *const u8, _len: usize) -> Result<(), EnclaveError> {
        Err(EnclaveError::StrictMlockFailed { os_error: -1 })
    }
    #[cfg(any(kani, all(not(unix), not(windows))))]
    pub(super) fn unlock_memory(_ptr: *const u8, _len: usize, permit: ZeroizedDropPermit) {
        let _ = permit.consume_for_munlock();
    }
    #[cfg(any(kani, all(not(unix), not(windows))))]
    pub(super) fn harden_process_dumpable() -> Result<(), EnclaveError> { Ok(()) }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_locked_buffer_bounds_and_zeroize() {
        let len: usize = kani::any();
        if len == 0 {
            assert_eq!(LockedBuffer::new(len).unwrap_err(), EnclaveError::ZeroLength);
            return;
        }
        if len > MAX_ENCLAVE_BYTES {
            assert_eq!(LockedBuffer::new(len).unwrap_err(),
                EnclaveError::ExceedsMaxBytes { requested: len }
            );
            return;
        }
        kani::assume(len <= 64);
        let mut buf = LockedBuffer::new(len).expect("valid bounded size must succeed");
        assert_eq!(buf.len(), len);
        assert!(!buf.is_empty());
        assert_eq!(buf.as_ref().len(), len);
        let idx: usize = kani::any();
        kani::assume(idx < len);
        let byte: u8 = kani::any();
        buf.as_mut()[idx] = byte;
        assert_eq!(buf.as_ref()[idx], byte);
        buf.zeroize();
        assert_eq!(buf.as_ref()[idx], 0);
    }
    #[kani::proof]
    fn prove_from_slice_zeroizing() {
        let len: usize = kani::any();
        kani::assume(len <= 32);
        let mut src = vec![0xA5u8; len];
        let res = LockedBuffer::from_slice_zeroizing(&mut src);
        if len == 0 {
            assert_eq!(res.unwrap_err(), EnclaveError::ZeroLength);
        } else {
            let buf = res.expect("bounded slice must succeed");
            assert_eq!(buf.len(), len);
            let idx: usize = kani::any();
            kani::assume(idx < len);
            assert_eq!(src[idx], 0);
            assert_eq!(buf.as_slice()[idx], 0xA5);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn harden_process_dumpable_succeeds() {
        harden_process_dumpable().expect("harden_process_dumpable should succeed");
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `PR_GET_DUMPABLE` takes no pointers and returns 0/1 dumpable flag.
            let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            assert_eq!(dumpable, 0, "PR_GET_DUMPABLE must be 0 after hardening");
        }
    }
    #[test]
    fn lock_strict_respects_mlock_or_reports_errno() {
        let mut buf = LockedBuffer::new(4096).expect("4096-byte allocation");
        assert!(!format!("{buf:?}").contains("0, 0, 0"));
        match buf.lock_strict() {
            Ok(()) => assert!(buf.is_mlocked()),
            Err(EnclaveError::StrictMlockFailed { os_error }) => {
                assert_ne!(os_error, 0);
                assert!(!buf.is_mlocked());
            }
            Err(other) => panic!("unexpected error from lock_strict: {other:?}"),
        }
    }
    #[test]
    fn capacity_bounds_zeroizing_seal_and_redacted_debug() {
        assert_eq!(LockedBuffer::new(0).unwrap_err(), EnclaveError::ZeroLength);
        assert_eq!(
            LockedBuffer::new(MAX_ENCLAVE_BYTES + 1).unwrap_err(),
            EnclaveError::ExceedsMaxBytes { requested: MAX_ENCLAVE_BYTES + 1 }
        );
        let mut empty: [u8; 0] = [];
        assert_eq!(LockedBuffer::from_slice_zeroizing(&mut empty).unwrap_err(), EnclaveError::ZeroLength);

        let mut raw_key = [0xC7u8; 32];
        let mut sealed = LockedBuffer::from_slice_zeroizing(&mut raw_key).expect("seal 32-byte key");
        assert_eq!(raw_key, [0u8; 32], "source secret slice must be zeroized immediately");
        assert_eq!(sealed.len(), 32);
        assert!(!sealed.is_empty());
        assert_eq!(sealed.as_slice(), &[0xC7u8; 32]);
        assert_eq!(sealed.as_ref(), &[0xC7u8; 32]);
        let dbg = format!("{sealed:?}");
        assert!(dbg.contains("LockedBuffer") && !dbg.contains("199") && !dbg.contains("0xc7"));

        sealed.as_mut_slice()[0] = 0x42;
        assert_eq!(sealed.as_mut()[0], 0x42);
        assert_eq!(sealed.lifecycle_phase(), ENCLAVE_PHASE_SECRET_LOADED);
        assert!(!sealed.is_zeroized());
        sealed.zeroize();
        assert!(sealed.is_zeroized());
        assert_eq!(sealed.as_slice(), &[0u8; 32]);
    }

    #[test]
    fn enclave_lease_machine_three_phase_lifecycle_and_drop_permit() {
        let buf = LockedBuffer::new(64).expect("allocate 64-byte buffer");
        assert_eq!(buf.lifecycle_phase(), ENCLAVE_PHASE_ALLOCATED);
        assert!(buf.is_zeroized());
        drop(buf);

        let mut lease =
            VerifiedEnclaveLeaseMachine::try_allocate(128, true, true, true).expect("valid lease");
        assert_eq!(lease.potential(), 0);
        assert_eq!(lease.phase(), ENCLAVE_PHASE_ALLOCATED);
        assert!(lease.mark_secret_loaded());
        assert_eq!(lease.phase(), ENCLAVE_PHASE_SECRET_LOADED);
        assert!(!lease.is_zeroized());
        assert!(lease.finalize_zeroized_for_drop(false).is_none());
        let permit = lease
            .finalize_zeroized_for_drop(true)
            .expect("zeroized buffer mints single-fire drop permit");
        assert_eq!(lease.phase(), ENCLAVE_PHASE_ZEROIZED_READY_TO_DROP);
        assert!(lease.is_zeroized());
        assert!(!lease.is_mlocked());
        assert!(lease.finalize_zeroized_for_drop(true).is_none());
        assert!(!lease.mark_secret_loaded());
        assert!(permit.consume_for_munlock());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_route_change_fd_and_nonblocking_drain_work() {
        use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

        if let Ok(nl_fd) = open_netlink_route_change_fd() {
            assert_eq!(drain_nonblocking_fd(nl_fd.as_fd()), 0);
        }

        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-int stack array for `pipe2`.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 must succeed");
        // SAFETY: `pipe2` initialized two valid owned descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `pipe2` initialized two valid owned descriptors.
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let payload = [0x5Au8; 9_000];
        // SAFETY: `write_fd` is open and `payload` is a valid stack slice.
        let written = unsafe {
            libc::write(
                write_fd.as_raw_fd(),
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
            )
        };
        assert!(written > 0);
        assert_eq!(drain_nonblocking_fd(read_fd.as_fd()), written as usize);
        assert_eq!(drain_nonblocking_fd(read_fd.as_fd()), 0);
    }
}
