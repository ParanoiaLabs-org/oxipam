//! The failure delay of `libpam/pam_delay.c`.

/// `_pam_compute_delay`: a pseudo-random time around `base` microseconds,
/// between 0.5x and 1.5x. Same generator as the C code (an LCG, three
/// samples averaged), seeded with the start time in seconds.
pub fn compute_delay(seed: u32, base: u32) -> u32 {
    let mut seed = seed;
    let mut sum = 0f64;
    for _ in 0..3 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        sum += f64::from((seed / 10) % 1_000_000);
    }
    let sum = (sum / 3.0) / 1e6 - 0.5;
    (f64::from(base) * (1.0 + sum)) as u32
}

/// The delay bookkeeping of a handle (`struct _pam_fail_delay`).
///
/// Faithful to a quirk of the C code: `_pam_reset_timer` clears only the
/// `set` flag, so the last delay value survives and is what a later
/// `PAM_FAIL_DELAY` callback is handed, even when nobody asked for a delay
/// again. Applications see that value, so we keep it too.
#[derive(Clone, Copy, Default, Debug)]
pub struct FailDelay {
    set: bool,
    delay: u32,
}

impl FailDelay {
    /// `pam_fail_delay`: remember the largest request since the last reset.
    pub fn request(&mut self, usec: u32) {
        let largest = if self.set { self.delay } else { 0 };
        self.set = true;
        if largest < usec {
            self.delay = usec;
        }
    }

    pub fn is_set(&self) -> bool {
        self.set
    }

    /// The delay value as `_pam_await_timer` reads it (possibly stale).
    pub fn value(&self) -> u32 {
        self.delay
    }

    /// `_pam_reset_timer`.
    pub fn reset(&mut self) {
        self.set = false;
    }

    /// What was requested since the last reset, and reset. `None` if
    /// nothing was.
    pub fn take_request(&mut self) -> Option<u32> {
        let r = self.set.then_some(self.delay);
        *self = FailDelay::default();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_stays_within_half_and_one_and_a_half() {
        for seed in [0u32, 1, 1_700_000_000, u32::MAX] {
            let d = compute_delay(seed, 2_000_000);
            assert!((1_000_000..=3_000_000).contains(&d), "{d}");
        }
        assert_eq!(compute_delay(123, 0), 0);
    }

    #[test]
    fn keeps_largest() {
        let mut f = FailDelay::default();
        f.request(10);
        f.request(5);
        assert_eq!(f.value(), 10);
        f.reset();
        assert!(!f.is_set());
        // The stale value survives a reset, as in the C library.
        assert_eq!(f.value(), 10);
        f.request(0);
        assert_eq!(f.value(), 10);
        assert_eq!(f.take_request(), Some(10));
        assert_eq!(f.take_request(), None);
    }
}
