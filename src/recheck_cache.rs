// SPDX-License-Identifier: MIT
//! Briefly cache full validation for per-file installation and worker supervision.
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(1);

pub(crate) struct Recent {
    origin: Instant,
    /// Milliseconds after `origin` of the last full check, plus one (0 = never).
    last: AtomicU64,
}

impl Recent {
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
    pub(crate) fn fresh(&self) -> bool {
        match self.last.load(Ordering::Acquire) {
            0 => false,
            at => {
                self.origin
                    .elapsed()
                    .saturating_sub(Duration::from_millis(at - 1))
                    < WINDOW
            }
        }
    }
    pub(crate) fn mark(&self) {
        self.last.store(
            self.origin.elapsed().as_millis() as u64 + 1,
            Ordering::Release,
        );
    }
}
