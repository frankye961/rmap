//! Shared scan defaults and resource bounds; protocol constants stay with their modules.

pub const DEFAULT_TIMEOUT_MS: u64 = 1000;
pub const DEFAULT_CONCURRENCY: usize = 256;
pub const MAX_CONCURRENCY: usize = 1024;
pub const MAX_TARGETS: usize = 4096;
pub const DEFAULT_ACTIVE_MAX_PROBES: usize = 64;
pub const DEFAULT_ACTIVE_TIMEOUT_MS: u64 = 60_000;
pub const MAX_ACTIVE_TIMEOUT_MS: u64 = 3_600_000;
pub const ACTIVE_BATCH_SIZE: usize = 16;
pub const MAX_PROBE_REASON_CHARS: usize = 512;
