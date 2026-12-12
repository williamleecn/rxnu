//! Stage M62 (`v11.2.0`) — TCB Synchronization Bit Layouts & Cache-Line Telemetry Constants.

/// Upper 32 bits of `IrqSpinLock::tickets` store `next_ticket`; lower 32 bits store `now_serving`.
pub const TICKET_NEXT_SHIFT: u32 = 32;
pub const TICKET_NEXT_UNIT: u64 = 1u64 << 32;
pub const TICKET_SERVING_MASK: u64 = 0xFFFF_FFFF;

/// `IrqRwLock::state` bit layout (Writer-Preferring 64-bit atomic word):
/// - Bits `0..=30`: active shared reader count (`0..=0x7FFF_FFFF`)
/// - Bit `31`: exclusive writer active (`RWLOCK_WRITER_ACTIVE`)
/// - Bits `32..=62`: waiting writers count (`RWLOCK_WRITER_WAIT_UNIT` = `1 << 32`)
pub const RWLOCK_READER_MASK: u64 = 0x7FFF_FFFF;
pub const RWLOCK_WRITER_ACTIVE: u64 = 1u64 << 31;
pub const RWLOCK_ACTIVE_MASK: u64 = RWLOCK_READER_MASK | RWLOCK_WRITER_ACTIVE;
pub const RWLOCK_WRITER_WAIT_SHIFT: u32 = 32;
pub const RWLOCK_WRITER_WAIT_UNIT: u64 = 1u64 << 32;
pub const RWLOCK_WRITER_BLOCK_READERS_MASK: u64 = (!0xFFFF_FFFFu64) | RWLOCK_WRITER_ACTIVE;

/// `SeqLock::seq` parity bit: odd sequence indicates an in-flight writer epoch.
pub const SEQLOCK_WRITER_ODD_BIT: u64 = 1;

/// Maximum spin backoff multiplier per ticket distance step.
pub const TICKET_MAX_BACKOFF_SPINS: u32 = 8;
