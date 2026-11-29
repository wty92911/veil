//! Exponential reconnect backoff with jitter.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Exponential backoff: `initial * 2^n`, capped at `max`, with ±25 % jitter.
#[derive(Debug, Clone)]
pub struct Backoff {
    initial: Duration,
    max: Duration,
    current: Duration,
    seed: u64,
}

impl Backoff {
    /// Creates a backoff. `initial` is clamped to at least 1 ms and `max` to at
    /// least `initial`.
    #[must_use]
    pub fn new(initial: Duration, max: Duration) -> Self {
        let initial = initial.max(Duration::from_millis(1));
        let max = max.max(initial);
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x9e37_79b9_7f4a_7c15, |d| u64::from(d.subsec_nanos()) | 1);
        Self {
            initial,
            max,
            current: initial,
            seed,
        }
    }

    /// Returns the next delay and advances the schedule.
    pub fn next_delay(&mut self) -> Duration {
        let base = self.current;
        self.current = (self.current * 2).min(self.max);
        let jittered = self.jitter(base);
        jittered.min(self.max)
    }

    /// Resets the schedule after a successful connection.
    pub fn reset(&mut self) {
        self.current = self.initial;
    }

    fn jitter(&mut self, base: Duration) -> Duration {
        // xorshift64; quality is irrelevant, we only need de-synchronisation.
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        let quarter = base / 4;
        let span = u64::try_from(quarter.as_nanos()).unwrap_or(u64::MAX);
        if span == 0 {
            return base;
        }
        let offset = Duration::from_nanos(self.seed % (2 * span));
        base.saturating_sub(quarter) + offset
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Backoff;

    #[test]
    fn grows_caps_and_resets() {
        let ms = Duration::from_millis;
        let mut b = Backoff::new(ms(100), ms(1000));
        let d: Vec<_> = (0..8).map(|_| b.next_delay()).collect();
        assert!(d[0] >= ms(75) && d[0] <= ms(125), "{d:?}");
        assert!(d[1] >= ms(150) && d[1] <= ms(250), "{d:?}");
        assert!(d.iter().all(|x| *x <= ms(1000)), "{d:?}");
        assert!(d[7] >= ms(750), "{d:?}");
        b.reset();
        assert!(b.next_delay() <= ms(125));
    }

    #[test]
    fn degenerate_inputs_are_clamped() {
        let mut b = Backoff::new(Duration::ZERO, Duration::ZERO);
        assert!(b.next_delay() <= Duration::from_millis(1));
    }
}
