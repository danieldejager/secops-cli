//! Local documented rate limits. The tool blocks a request when the local
//! budget is used. It does not retry automatically.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct RateLimit {
    pub burst_per_minute: u32,
    pub daily: u32,
    minute: VecDeque<Instant>,
    day: VecDeque<Instant>,
}

impl RateLimit {
    pub fn new(burst_per_minute: u32, daily: u32) -> Self {
        Self {
            burst_per_minute,
            daily,
            minute: VecDeque::new(),
            day: VecDeque::new(),
        }
    }

    pub fn malurl() -> Self {
        Self::new(10, 1000)
    }

    pub fn msin() -> Self {
        Self::new(30, 1000)
    }

    fn prune(&mut self, now: Instant) {
        while self
            .minute
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.minute.pop_front();
        }
        while self
            .day
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(86400))
        {
            self.day.pop_front();
        }
    }

    pub fn check(&mut self) -> Result<(), String> {
        let now = Instant::now();
        self.prune(now);
        if self.minute.len() as u32 >= self.burst_per_minute {
            return Err(format!(
                "local rate limit reached: {} requests per minute",
                self.burst_per_minute
            ));
        }
        if self.day.len() as u32 >= self.daily {
            return Err(format!(
                "local rate limit reached: {} requests per day",
                self.daily
            ));
        }
        Ok(())
    }

    pub fn record(&mut self) {
        let now = Instant::now();
        self.prune(now);
        self.minute.push_back(now);
        self.day.push_back(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_when_burst_is_used() {
        let mut limit = RateLimit::new(2, 1000);
        limit.check().unwrap();
        limit.record();
        limit.check().unwrap();
        limit.record();
        let err = limit.check().unwrap_err();
        assert!(err.contains("local rate limit reached"));
    }
}
