pub mod clean;

use mystery_derive::MysteryDerive;
use std::sync::atomic::{AtomicU64, Ordering};

/// Guard object whose Drop impl silently performs filesystem I/O (`Fs`).
pub struct TempGuard {
    pub path: String,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// Audit context mirroring the Clarion Phase 1 specification example
#[derive(Debug, MysteryDerive)]
pub struct AuditCtx<'a> {
    pub counter: &'a AtomicU64,
    pub cache: Vec<u8>,
}

/// Function containing hidden !Freeze shared_mut, bounds_check, div_by_zero, and implicit Drop(Fs).
pub fn process(ctx: &AuditCtx, idx: usize, file: TempGuard) -> u64 {
    let val = ctx.cache[idx] as u64;
    let out = ctx.counter.fetch_add(val, Ordering::Relaxed) / (idx as u64);
    let _keep = &file.path;
    out
}
