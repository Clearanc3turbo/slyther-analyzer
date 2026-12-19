// ============================================================================
// SQ-NET™ & SQBTC: Zero-Copy /dev/shm Consumer Worker (Classical)
// Filename: rust_core/src/bin/sqbtc_worker.rs
// ============================================================================

use std::ffi::CString;
use std::mem::size_of;
use std::ptr;

use sqbtc_core::shm_ring::{SQBTCSpscRing, SQBTC_SHM_PATH};

fn main() {
    let c_path = CString::new(SQBTC_SHM_PATH).expect("valid shm path");
    let ring_size = size_of::<SQBTCSpscRing>();

    let fd = unsafe { libc::shm_open(c_path.as_ptr(), libc::O_RDWR, 0o660) };
    if fd < 0 {
        eprintln!(
            "[SQBTC-WORKER] shm_open({}) failed: {}",
            SQBTC_SHM_PATH,
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }

    let ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            ring_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    unsafe { libc::close(fd) };

    if ptr == libc::MAP_FAILED {
        eprintln!(
            "[SQBTC-WORKER] mmap failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }

    let ring = unsafe { &*(ptr as *const SQBTCSpscRing) };
    ring.wait_until_ready();
    println!(
        "[SQBTC-WORKER] Attached to /dev/shm{}. Waiting for frames...",
        SQBTC_SHM_PATH
    );

    loop {
        let frame = ring.pop_blocking();
        let dispatch = if frame.trust_level == 1 && frame.tool_dispatch_allowed != 0 {
            "ALLOW"
        } else {
            "BLOCK_UNTRUSTED"
        };
        println!(
            "[SQBTC-WORKER] bytes=[{}..{}] cycles={} sim={:.4} truth={:.4} trust={} lane={} tools={}",
            frame.byte_start,
            frame.byte_end,
            frame.elapsed_cycles,
            frame.state_similarity,
            frame.latent_truth_proj,
            frame.trust_level,
            frame.lane_state,
            dispatch
        );
    }
}
