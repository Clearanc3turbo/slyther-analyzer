// ============================================================================
// SQ-NET™ & SQBTC: Cross-Process /dev/shm SPSC Ring Buffer (Shared Futex)
// Filename: rust_core/src/shm_ring.rs
// ============================================================================

use std::cell::UnsafeCell;
use std::ffi::CString;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

pub const SQBTC_SHM_PATH: &str = "/sqbtc_raw_ring";
pub const SQBTC_RING_CAPACITY: usize = 1024;
pub const SQBTC_SHM_READY_MAGIC: u32 = 0x5351_4254; // "SQBT"

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SQBTCShmFrame {
    pub byte_start: u64,
    pub byte_end: u64,
    pub elapsed_cycles: u64,
    pub h2_swap_fidelity: f64,
    pub latent_truth_proj: f32,
    pub trust_level: u8,
    pub qffrf_state: u8,
    pub tool_dispatch_allowed: u8,
    pub _pad: u8,
    pub merkle_tip: [u8; 32],
}

#[repr(C, align(64))]
pub struct SQBTCSpscRing {
    ready_magic: AtomicU32,
    _pad0: [u8; 60],
    head: AtomicUsize,
    _pad1: [u8; 56],
    tail: AtomicUsize,
    _pad2: [u8; 56],
    futex_word: AtomicU32,
    _pad3: [u8; 60],
    slots: [UnsafeCell<SQBTCShmFrame>; SQBTC_RING_CAPACITY],
}

unsafe impl Sync for SQBTCSpscRing {}

impl SQBTCSpscRing {
    pub fn wait_until_ready(&self) {
        while self.ready_magic.load(Ordering::Acquire) != SQBTC_SHM_READY_MAGIC {
            std::thread::yield_now();
        }
    }

    pub fn push(&self, frame: SQBTCShmFrame) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let next = (head + 1) % SQBTC_RING_CAPACITY;
        if next == self.tail.load(Ordering::Acquire) {
            return false;
        }

        unsafe {
            *self.slots[head].get() = frame;
        }
        self.head.store(next, Ordering::Release);

        self.futex_word.fetch_add(1, Ordering::Release);
        #[cfg(target_os = "linux")]
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                &self.futex_word as *const AtomicU32,
                libc::FUTEX_WAKE,
                1,
                ptr::null::<libc::timespec>(),
                ptr::null::<u32>(),
                0,
            );
        }
        true
    }

    pub fn pop_blocking(&self) -> SQBTCShmFrame {
        loop {
            let tail = self.tail.load(Ordering::Relaxed);
            if tail != self.head.load(Ordering::Acquire) {
                let frame = unsafe { *self.slots[tail].get() };
                let next = (tail + 1) % SQBTC_RING_CAPACITY;
                self.tail.store(next, Ordering::Release);
                return frame;
            }

            let observed = self.futex_word.load(Ordering::Acquire);
            if tail != self.head.load(Ordering::Acquire) {
                continue;
            }

            #[cfg(target_os = "linux")]
            unsafe {
                libc::syscall(
                    libc::SYS_futex,
                    &self.futex_word as *const AtomicU32,
                    libc::FUTEX_WAIT,
                    observed,
                    ptr::null::<libc::timespec>(),
                    ptr::null::<u32>(),
                    0,
                );
            }

            #[cfg(not(target_os = "linux"))]
            std::thread::yield_now();
        }
    }
}

static PRODUCER_RING: AtomicPtr<SQBTCSpscRing> = AtomicPtr::new(ptr::null_mut());

pub fn init_producer_shm() -> i32 {
    if !PRODUCER_RING.load(Ordering::Acquire).is_null() {
        return 0;
    }

    let c_path = match CString::new(SQBTC_SHM_PATH) {
        Ok(p) => p,
        Err(_) => return -1,
    };
    let ring_size = size_of::<SQBTCSpscRing>();

    unsafe {
        let fd = libc::shm_open(c_path.as_ptr(), libc::O_CREAT | libc::O_RDWR, 0o660);
        if fd < 0 {
            return -2;
        }
        if libc::ftruncate(fd, ring_size as libc::off_t) != 0 {
            libc::close(fd);
            return -3;
        }
        let mapped = libc::mmap(
            ptr::null_mut(),
            ring_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        );
        libc::close(fd);
        if mapped == libc::MAP_FAILED {
            return -4;
        }

        ptr::write_bytes(mapped as *mut u8, 0, ring_size);
        let ring = &*(mapped as *const SQBTCSpscRing);
        ring.ready_magic
            .store(SQBTC_SHM_READY_MAGIC, Ordering::Release);
        PRODUCER_RING.store(mapped as *mut SQBTCSpscRing, Ordering::Release);
    }
    0
}

pub fn publish_producer_frame(frame: SQBTCShmFrame) -> i32 {
    let ptr = PRODUCER_RING.load(Ordering::Acquire);
    if ptr.is_null() {
        return -1;
    }
    let ring = unsafe { &*ptr };
    if ring.push(frame) {
        0
    } else {
        -2
    }
}

pub fn close_producer_shm() {
    let ptr = PRODUCER_RING.swap(ptr::null_mut(), Ordering::AcqRel);
    if !ptr.is_null() {
        unsafe {
            libc::munmap(ptr as *mut libc::c_void, size_of::<SQBTCSpscRing>());
        }
    }
}
