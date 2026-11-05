//! The suspend offset (SPEC.md FR-PROBE-4, design note 12 D6, PK12-D9):
//! `CLOCK_BOOTTIME − CLOCK_MONOTONIC`, which grows only while the system is
//! suspended; an advance of [`RESUME_MS`] or more is a resume.

use nix::time::{ClockId, clock_gettime};

/// The advance of the offset taken as a resume.
pub const RESUME_MS: i64 = 1000;

fn ms(clock: ClockId) -> i64 {
    // These clocks exist on every Linux PolyWAN supports; a failure reads
    // as no advance.
    clock_gettime(clock).map_or(0, |t| t.tv_sec() * 1000 + t.tv_nsec() / 1_000_000)
}

/// The offset now, in milliseconds, with the tests' injected suspend.
pub fn suspend_offset_ms() -> i64 {
    let injected = i64::try_from(crate::test_hooks::suspended_ms()).unwrap_or(i64::MAX / 2);
    ms(ClockId::CLOCK_BOOTTIME) - ms(ClockId::CLOCK_MONOTONIC) + injected
}

/// Whether the offset advanced by a resume between `before` and `after`.
pub fn resumed(before: i64, after: i64) -> bool {
    after.saturating_sub(before) >= RESUME_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offset_is_steady_while_running() {
        let a = suspend_offset_ms();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = suspend_offset_ms();
        assert!(!resumed(a, b), "{a} {b}");
        assert!(resumed(a, a + RESUME_MS) && !resumed(a, a + RESUME_MS - 1));
    }
}
